use std::{backtrace::Backtrace, mem, sync::Mutex};

enum ErrorStack {
    Missing,
    Captured(Backtrace),
    Reported,
}

static ERROR_STACK: Mutex<ErrorStack> = Mutex::new(ErrorStack::Missing);

/// TRACE が有効なら失敗箇所の履歴を取得する。シンボル解決はここでは行わない。
pub fn capture_error_stack() {
    if !tracing::enabled!(tracing::Level::TRACE) {
        return;
    }
    if let Ok(mut stack) = ERROR_STACK.lock()
        && matches!(*stack, ErrorStack::Missing)
    {
        *stack = ErrorStack::Captured(Backtrace::force_capture());
    }
}

/// 同期コンテキストで履歴を解決して出力する。未取得なら呼び出し元で取得する。
#[inline(never)]
pub fn trace_error_stack() {
    capture_error_stack();
    let backtrace = {
        let Ok(mut stack) = ERROR_STACK.lock() else {
            return;
        };
        if !matches!(*stack, ErrorStack::Captured(_)) {
            return;
        }
        mem::replace(&mut *stack, ErrorStack::Reported)
    };
    let ErrorStack::Captured(backtrace) = backtrace else {
        return;
    };
    tracing::trace!("エラー時の呼び出し履歴");
    for line in backtrace.to_string().lines() {
        tracing::trace!(frame = %line, "呼び出し履歴のフレーム");
    }
}

pub(crate) fn trace_failure<E>(_: &E) {
    capture_error_stack();
}
