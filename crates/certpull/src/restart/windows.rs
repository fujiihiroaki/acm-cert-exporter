use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use certpull_core::CommandFailure;
use tokio::{process::Command, time::timeout_at};
use windows::{
    Win32::Foundation::{
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_NOT_ACTIVE,
        ERROR_SERVICE_REQUEST_TIMEOUT, ERROR_SERVICE_SPECIFIC_ERROR, WIN32_ERROR,
    },
    Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTINUE_PENDING,
        SERVICE_CONTROL_STOP, SERVICE_PAUSE_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, StartServiceW,
    },
    core::{Error, PCWSTR},
};

use super::SERVICE_TIMEOUT;
use crate::settings::{ServerKind, WebServerSettings};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const NO_STOP_REQUESTED: u8 = 0;
const STOP_REQUESTED: u8 = 1;
const CANCELLED: u8 = 2;

impl WebServerSettings {
    pub(super) fn validation_command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command.arg("-t");
        if self.kind == ServerKind::Nginx
            && let Some(directory) = self.binary.parent()
        {
            command.current_dir(directory);
        }
        command
    }

    pub(super) async fn apply_service(&self) -> Result<(), CommandFailure> {
        let name = self.service.clone();
        run_scm(SERVICE_TIMEOUT, RECOVERY_TIMEOUT, move |budget| {
            let service = ScHandle::open(&name, budget)?;
            restart_service(&service, budget, thread::sleep)
        })
        .await
    }
}

struct Budget {
    deadline: Instant,
    recovery_deadline: Instant,
    phase: Arc<AtomicU8>,
}

impl Budget {
    fn remaining(&self) -> Result<Duration, CommandFailure> {
        let deadline = match self.phase.load(Ordering::Relaxed) {
            CANCELLED => return Err(CommandFailure::TimedOut),
            STOP_REQUESTED => self.recovery_deadline,
            _ => self.deadline,
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(CommandFailure::TimedOut)
        } else {
            Ok(remaining)
        }
    }

    fn begin_stop(&self) -> Result<(), CommandFailure> {
        self.phase
            .compare_exchange(
                NO_STOP_REQUESTED,
                STOP_REQUESTED,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .map_err(|_| CommandFailure::TimedOut)?;
        // 期限を過ぎてから新たな停止要求は出さない。
        if Instant::now() >= self.deadline || self.phase.load(Ordering::Relaxed) == CANCELLED {
            return Err(CommandFailure::TimedOut);
        }
        Ok(())
    }
}

struct CancelOnDrop(Arc<AtomicU8>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(CANCELLED, Ordering::Relaxed);
    }
}

async fn run_scm(
    limit: Duration,
    recovery: Duration,
    operation: impl FnOnce(&Budget) -> Result<(), CommandFailure> + Send + 'static,
) -> Result<(), CommandFailure> {
    let deadline = Instant::now() + limit;
    let recovery_deadline = deadline + recovery;
    let phase = Arc::new(AtomicU8::new(NO_STOP_REQUESTED));
    let budget = Budget {
        deadline,
        recovery_deadline,
        phase: Arc::clone(&phase),
    };
    let _cancel = CancelOnDrop(Arc::clone(&phase));
    let mut worker = tokio::task::spawn_blocking(move || {
        budget.remaining()?;
        let result = operation(&budget);
        if Instant::now() >= deadline {
            Err(CommandFailure::TimedOut)
        } else {
            result
        }
    });
    match timeout_at(deadline.into(), &mut worker).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(CommandFailure::Service {
            operation: "SCM worker",
            code: 0,
        }),
        Err(_) => {
            // 停止要求と期限が競合しても、停止前に取り消すか復旧を待つかを一度だけ決める。
            if phase.compare_exchange(
                NO_STOP_REQUESTED,
                CANCELLED,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) == Err(STOP_REQUESTED)
            {
                let _ = timeout_at(recovery_deadline.into(), worker).await;
            }
            Err(CommandFailure::TimedOut)
        }
    }
}

trait Service {
    fn status(&self) -> Result<SERVICE_STATUS_PROCESS, CommandFailure>;
    fn stop(&self) -> Result<(), CommandFailure>;
    fn start(&self) -> Result<(), CommandFailure>;
}

fn restart_service(
    service: &impl Service,
    budget: &Budget,
    sleep: impl Fn(Duration),
) -> Result<(), CommandFailure> {
    let query = || -> Result<_, CommandFailure> {
        budget.remaining()?;
        let status = service.status()?;
        budget.remaining()?;
        Ok(status)
    };
    let wait = || {
        sleep(budget.remaining()?.min(POLL_INTERVAL));
        Ok::<_, CommandFailure>(())
    };

    loop {
        match query()?.dwCurrentState {
            SERVICE_STOPPED => break,
            SERVICE_STOP_PENDING => {
                while query()?.dwCurrentState != SERVICE_STOPPED {
                    wait()?;
                }
                break;
            }
            SERVICE_START_PENDING | SERVICE_PAUSE_PENDING | SERVICE_CONTINUE_PENDING => wait()?,
            _ => {
                budget.begin_stop()?;
                match service.stop() {
                    Ok(()) => {}
                    Err(CommandFailure::Service { code, .. })
                        if code == ERROR_SERVICE_NOT_ACTIVE.0 as i32 =>
                    {
                        break;
                    }
                    Err(error @ CommandFailure::Service { code, .. })
                        if code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL.0 as i32 =>
                    {
                        match query()?.dwCurrentState {
                            SERVICE_STOPPED => break,
                            SERVICE_STOP_PENDING => wait()?,
                            _ => return Err(error),
                        }
                    }
                    // 停止要求への応答がなくても、サービスが後から停止することがある。
                    Err(CommandFailure::Service { code, .. })
                        if code == ERROR_SERVICE_REQUEST_TIMEOUT.0 as i32 => {}
                    Err(error) => return Err(error),
                }
                while query()?.dwCurrentState != SERVICE_STOPPED {
                    wait()?;
                }
                break;
            }
        }
    }
    budget.remaining()?;
    match service.start() {
        Ok(()) => {}
        Err(CommandFailure::Service { code, .. })
            if code == ERROR_SERVICE_ALREADY_RUNNING.0 as i32 => {}
        Err(error) => return Err(error),
    }
    loop {
        let status = query()?;
        match status.dwCurrentState {
            SERVICE_RUNNING => return Ok(()),
            SERVICE_STOPPED if status.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR.0 => {
                return Err(CommandFailure::ServiceSpecific {
                    code: status.dwServiceSpecificExitCode,
                });
            }
            SERVICE_STOPPED => {
                return Err(CommandFailure::Service {
                    operation: "SERVICE_RUNNING",
                    code: status.dwWin32ExitCode as i32,
                });
            }
            _ => wait()?,
        }
    }
}

struct ScHandle {
    raw: SC_HANDLE,
}

impl ScHandle {
    fn open(name: &str, budget: &Budget) -> Result<Self, CommandFailure> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        budget.remaining()?;
        // SAFETY: NULL はローカルの既定 SCM を指定する。成功時は所有ハンドルを受け取る。
        let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|err| scm_error("OpenSCManagerW", err))?;
        let manager = Self { raw: manager };
        budget.remaining()?;
        // SAFETY: manager は有効で、name は呼び出し中有効な NUL 終端 UTF-16 文字列。
        let service = unsafe {
            OpenServiceW(
                manager.raw,
                PCWSTR(name.as_ptr()),
                SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
            )
        }
        .map_err(|err| scm_error("OpenServiceW", err))?;
        Ok(Self { raw: service })
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 成功した Open 呼び出しの所有ハンドルを Drop で一度だけ閉じる。
        let _ = unsafe { CloseServiceHandle(self.raw) };
    }
}

impl Service for ScHandle {
    fn status(&self) -> Result<SERVICE_STATUS_PROCESS, CommandFailure> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: status は初期化済みの repr(C) 構造体。OS に書き込ませる間だけ
        // 同じサイズの排他的なバイトスライスとして扱う。
        let buffer = unsafe {
            std::slice::from_raw_parts_mut(
                std::ptr::from_mut(&mut status).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        // SAFETY: ハンドルと出力バッファは呼び出し中有効で、必要なサイズを満たす。
        unsafe {
            QueryServiceStatusEx(self.raw, SC_STATUS_PROCESS_INFO, Some(buffer), &mut needed)
        }
        .map_err(|err| scm_error("QueryServiceStatusEx", err))?;
        Ok(status)
    }

    fn stop(&self) -> Result<(), CommandFailure> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: ハンドルは SERVICE_STOP を持ち、status は書き込み可能。
        unsafe { ControlService(self.raw, SERVICE_CONTROL_STOP, &mut status) }
            .map_err(|err| scm_error("ControlService(STOP)", err))
    }

    fn start(&self) -> Result<(), CommandFailure> {
        // SAFETY: ハンドルは SERVICE_START を持つ。追加のサービス引数は渡さない。
        unsafe { StartServiceW(self.raw, None) }.map_err(|err| scm_error("StartServiceW", err))
    }
}

fn scm_error(operation: &'static str, error: Error) -> CommandFailure {
    let code = WIN32_ERROR::from_error(&error).map_or_else(|| error.code().0, |code| code.0 as i32);
    CommandFailure::Service { operation, code }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque, path::PathBuf, sync::atomic::AtomicBool};
    use windows::Win32::{
        Foundation::ERROR_ACCESS_DENIED, System::Services::SERVICE_STATUS_CURRENT_STATE,
    };

    struct FakeService {
        states: RefCell<VecDeque<SERVICE_STATUS_CURRENT_STATE>>,
        operations: RefCell<Vec<&'static str>>,
        stop_error: Option<WIN32_ERROR>,
        start_error: Option<WIN32_ERROR>,
        start_exit_codes: (u32, u32),
    }

    impl FakeService {
        fn new(states: impl Into<VecDeque<SERVICE_STATUS_CURRENT_STATE>>) -> Self {
            Self {
                states: states.into().into(),
                operations: RefCell::default(),
                stop_error: None,
                start_error: None,
                start_exit_codes: (0, 0),
            }
        }
    }

    impl Service for FakeService {
        fn status(&self) -> Result<SERVICE_STATUS_PROCESS, CommandFailure> {
            self.operations.borrow_mut().push("status");
            Ok(SERVICE_STATUS_PROCESS {
                dwCurrentState: self.states.borrow_mut().pop_front().unwrap(),
                dwWin32ExitCode: self.start_exit_codes.0,
                dwServiceSpecificExitCode: self.start_exit_codes.1,
                ..Default::default()
            })
        }

        fn stop(&self) -> Result<(), CommandFailure> {
            self.operations.borrow_mut().push("stop");
            if let Some(error) = self.stop_error {
                return Err(scm_error("ControlService(STOP)", error.into()));
            }
            Ok(())
        }

        fn start(&self) -> Result<(), CommandFailure> {
            self.operations.borrow_mut().push("start");
            if let Some(error) = self.start_error {
                return Err(scm_error("StartServiceW", error.into()));
            }
            Ok(())
        }
    }

    fn budget() -> Budget {
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        Budget {
            deadline,
            recovery_deadline: deadline + RECOVERY_TIMEOUT,
            phase: Arc::default(),
        }
    }

    #[test]
    fn scm_errors_report_win32_codes_and_preserve_other_hresults() {
        use windows::core::HRESULT;

        for (hresult, expected) in [
            (HRESULT::from_win32(5), 5),
            (HRESULT::from_win32(1062), 1062),
            (HRESULT(0x8000_4005_u32 as i32), 0x8000_4005_u32 as i32),
        ] {
            let failure = scm_error("OpenServiceW", Error::from_hresult(hresult));
            assert!(matches!(
                failure,
                CommandFailure::Service {
                    operation: "OpenServiceW",
                    code
                } if code == expected
            ));
        }
    }

    #[test]
    fn waits_for_running_when_another_operation_started_the_service() {
        for (states, polls) in [
            (vec![SERVICE_RUNNING], 0),
            (vec![SERVICE_START_PENDING, SERVICE_RUNNING], 1),
        ] {
            let mut service = FakeService::new(
                [SERVICE_RUNNING, SERVICE_STOPPED]
                    .into_iter()
                    .chain(states)
                    .collect::<VecDeque<_>>(),
            );
            service.start_error = Some(ERROR_SERVICE_ALREADY_RUNNING);
            let waits = std::cell::Cell::new(0);
            restart_service(&service, &budget(), |_| waits.set(waits.get() + 1)).unwrap();
            assert_eq!(waits.get(), polls);
            assert!(service.states.borrow().is_empty());
        }
    }

    #[test]
    fn reports_failure_if_the_service_does_not_reach_running() {
        let mut service =
            FakeService::new([SERVICE_STOPPED, SERVICE_START_PENDING, SERVICE_STOPPED]);
        service.start_error = Some(ERROR_SERVICE_ALREADY_RUNNING);
        service.start_exit_codes = (ERROR_ACCESS_DENIED.0, 0);
        assert!(matches!(
            restart_service(&service, &budget(), |_| {}),
            Err(CommandFailure::Service {
                operation: "SERVICE_RUNNING",
                code: 5,
            })
        ));

        let mut service = FakeService::new([SERVICE_STOPPED]);
        service.start_error = Some(ERROR_ACCESS_DENIED);
        assert!(matches!(
            restart_service(&service, &budget(), |_| {}),
            Err(CommandFailure::Service {
                operation: "StartServiceW",
                code: 5,
            })
        ));
    }

    #[test]
    fn reports_service_specific_start_failure_and_other_win32_codes() {
        for (win32, message) in [
            (
                ERROR_SERVICE_SPECIFIC_ERROR.0,
                "サービス固有エラーコード 4294967295",
            ),
            (5, "OS エラーコード 5"),
        ] {
            let mut service =
                FakeService::new([SERVICE_STOPPED, SERVICE_START_PENDING, SERVICE_STOPPED]);
            service.start_exit_codes = (win32, u32::MAX);
            let failure = restart_service(&service, &budget(), |_| {}).unwrap_err();
            assert_eq!(
                failure.to_string(),
                format!("サービス制御に失敗しました: SERVICE_RUNNING ({message})")
            );
        }
    }

    #[test]
    fn waits_for_stop_then_start_and_skips_an_unnecessary_stop() {
        for (states, calls) in [
            (
                vec![
                    SERVICE_RUNNING,
                    SERVICE_STOP_PENDING,
                    SERVICE_STOPPED,
                    SERVICE_START_PENDING,
                    SERVICE_RUNNING,
                ],
                vec![
                    "status", "stop", "status", "status", "start", "status", "status",
                ],
            ),
            (
                vec![SERVICE_STOPPED, SERVICE_RUNNING],
                vec!["status", "start", "status"],
            ),
            (
                vec![SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_RUNNING],
                vec!["status", "status", "start", "status"],
            ),
        ] {
            let service = FakeService::new(states);
            restart_service(&service, &budget(), |_| {}).unwrap();
            assert_eq!(*service.operations.borrow(), calls);
        }
    }

    #[test]
    fn cannot_accept_stop_when_another_operation_is_stopping_the_service() {
        let mut service = FakeService::new([
            SERVICE_RUNNING,
            SERVICE_STOP_PENDING,
            SERVICE_STOPPED,
            SERVICE_START_PENDING,
            SERVICE_RUNNING,
        ]);
        service.stop_error = Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
        restart_service(&service, &budget(), |_| {}).unwrap();
        assert_eq!(
            *service.operations.borrow(),
            [
                "status", "stop", "status", "status", "start", "status", "status"
            ]
        );
    }

    #[test]
    fn cannot_accept_stop_proceeds_if_already_stopped_but_not_if_still_running() {
        let mut stopped = FakeService::new([SERVICE_RUNNING, SERVICE_STOPPED, SERVICE_RUNNING]);
        stopped.stop_error = Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
        restart_service(&stopped, &budget(), |_| {}).unwrap();
        assert_eq!(
            *stopped.operations.borrow(),
            ["status", "stop", "status", "start", "status"]
        );

        let mut running = FakeService::new([SERVICE_RUNNING, SERVICE_RUNNING]);
        running.stop_error = Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
        assert!(matches!(
            restart_service(&running, &budget(), |_| {}),
            Err(CommandFailure::Service { code, .. }) if code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL.0 as i32
        ));
        assert_eq!(*running.operations.borrow(), ["status", "stop", "status"]);
    }

    #[test]
    fn a_stop_request_timeout_polls_until_stopped_then_starts() {
        let mut service = FakeService::new([
            SERVICE_RUNNING,
            SERVICE_RUNNING,
            SERVICE_STOP_PENDING,
            SERVICE_STOPPED,
            SERVICE_START_PENDING,
            SERVICE_RUNNING,
        ]);
        service.stop_error = Some(ERROR_SERVICE_REQUEST_TIMEOUT);
        restart_service(&service, &budget(), |_| {}).unwrap();
        assert_eq!(
            *service.operations.borrow(),
            [
                "status", "stop", "status", "status", "status", "start", "status", "status"
            ]
        );
    }

    #[test]
    fn a_service_that_stops_before_the_stop_request_is_started() {
        let mut service =
            FakeService::new([SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_RUNNING]);
        service.stop_error = Some(ERROR_SERVICE_NOT_ACTIVE);
        restart_service(&service, &budget(), |_| {}).unwrap();
        assert_eq!(
            *service.operations.borrow(),
            ["status", "stop", "start", "status", "status"]
        );
    }

    #[test]
    fn stop_error_or_cancellation_prevents_start() {
        let mut service = FakeService::new([SERVICE_RUNNING]);
        service.stop_error = Some(ERROR_ACCESS_DENIED);
        assert!(matches!(
            restart_service(&service, &budget(), |_| {}),
            Err(CommandFailure::Service { code: 5, .. })
        ));
        assert_eq!(*service.operations.borrow(), ["status", "stop"]);

        let service = FakeService::new([SERVICE_RUNNING, SERVICE_STOP_PENDING]);
        let budget = budget();
        assert!(matches!(
            restart_service(&service, &budget, |interval| {
                assert_eq!(interval, POLL_INTERVAL);
                budget.phase.store(CANCELLED, Ordering::Relaxed);
            }),
            Err(CommandFailure::TimedOut)
        ));
        assert_eq!(*service.operations.borrow(), ["status", "stop", "status"]);
    }

    #[tokio::test]
    async fn a_late_stop_still_starts_the_service_but_reports_timeout() {
        let started = Arc::new(AtomicBool::new(false));
        let recorded_start = Arc::clone(&started);
        let result = run_scm(
            Duration::from_millis(200),
            Duration::from_secs(2),
            move |budget| {
                let mut service = FakeService::new([
                    SERVICE_RUNNING,
                    SERVICE_STOP_PENDING,
                    SERVICE_STOPPED,
                    SERVICE_RUNNING,
                ]);
                service.stop_error = Some(ERROR_SERVICE_REQUEST_TIMEOUT);
                let result = restart_service(&service, budget, |_| {
                    thread::sleep(
                        budget.deadline.saturating_duration_since(Instant::now())
                            + Duration::from_millis(20),
                    );
                });
                recorded_start.store(
                    service.operations.borrow().contains(&"start"),
                    Ordering::Relaxed,
                );
                result
            },
        )
        .await;
        assert!(matches!(result, Err(CommandFailure::TimedOut)));
        assert!(
            started.load(Ordering::Relaxed),
            "停止後に起動要求を送っていない"
        );
    }

    #[tokio::test]
    async fn a_blocked_stop_does_not_extend_the_recovery_deadline() {
        let ordinary = Duration::from_millis(200);
        let recovery = Duration::from_millis(100);
        let started = Instant::now();
        let (release, blocked) = std::sync::mpsc::channel();
        let (checked, was_cancelled) = std::sync::mpsc::channel();
        let result = run_scm(ordinary, recovery, move |budget| {
            budget.begin_stop()?;
            blocked.recv_timeout(Duration::from_secs(5)).unwrap();
            checked.send(budget.remaining().is_err()).unwrap();
            budget.remaining().map(|_| ())
        })
        .await;
        assert!(matches!(result, Err(CommandFailure::TimedOut)));
        assert!(started.elapsed() >= ordinary + recovery);
        release.send(()).unwrap();
        assert!(
            tokio::task::spawn_blocking(move || was_cancelled.recv_timeout(Duration::from_secs(5)))
                .await
                .unwrap()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn deadline_does_not_wait_for_a_blocked_scm_call() {
        assert_eq!(SERVICE_TIMEOUT, Duration::from_secs(120));
        assert_eq!(RECOVERY_TIMEOUT, Duration::from_secs(30));
        let started = Instant::now();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let error = run_scm(
            Duration::from_millis(100),
            Duration::from_secs(10),
            move |budget| {
                assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok());
                budget.remaining()?;
                panic!("タイムアウト後は SCM 操作を続けない");
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CommandFailure::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(2));
        tx.send(()).unwrap();
    }

    #[test]
    fn validation_uses_fixed_arguments_and_nginx_install_directory() {
        let directory = PathBuf::from(r"C:\Program Files\server");
        for kind in [ServerKind::Nginx, ServerKind::Apache] {
            let binary = directory.join(if kind == ServerKind::Nginx {
                "nginx.exe"
            } else {
                "httpd.exe"
            });
            let settings = WebServerSettings {
                kind,
                service: "web".into(),
                binary: binary.clone(),
                action: certpull_core::RestartAction::Restart,
            };
            let command = settings.validation_command();
            let command = command.as_std();
            assert_eq!(command.get_program(), binary.as_os_str());
            assert_eq!(command.get_args().collect::<Vec<_>>(), ["-t"]);
            assert_eq!(
                command.get_current_dir(),
                (kind == ServerKind::Nginx).then_some(directory.as_path())
            );
        }
    }
}
