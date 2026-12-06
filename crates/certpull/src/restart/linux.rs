use certpull_core::CommandFailure;
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::process::{Child, Command};

use super::{SERVICE_TIMEOUT, run_command};
use crate::settings::{ServerKind, WebServerSettings};

pub(super) fn kill_child_group(child: &Child) {
    // 子の PID がグループ ID になる。PID の再利用を避けるため、子を回収する前に送信する。
    let group = child
        .id()
        .filter(|&id| id > 1)
        .and_then(|id| i32::try_from(id).ok())
        .and_then(Pid::from_raw);
    if let Some(group) = group {
        let _ = kill_process_group(group, Signal::KILL);
    }
}

impl WebServerSettings {
    pub(super) fn validation_command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command.arg(match self.kind {
            ServerKind::Apache => "configtest",
            ServerKind::Nginx => "-t",
        });
        command
    }

    pub(super) async fn apply_service(&self) -> Result<(), CommandFailure> {
        let mut command = Command::new("systemctl");
        command.args([self.action.as_str(), "--", &self.service]);
        run_command(command, SERVICE_TIMEOUT).await
    }
}
