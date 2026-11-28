//! The most recent accepted provider request for a single turn.

use std::cell::Cell;
use zeroclaw_api::agent::TokenCountSource;

#[derive(Clone, Copy, Debug)]
pub struct PromptUsage {
    pub input_tokens: Option<(u64, TokenCountSource)>,
    pub trim_budget: Option<u64>,
    pub model_window: Option<u64>,
}

impl PromptUsage {
    pub(crate) fn new(
        input_tokens: Option<u64>,
        estimated_input_tokens: Option<u64>,
        trim_budget: Option<u64>,
        model_window: Option<u64>,
    ) -> Self {
        Self {
            input_tokens: input_tokens
                .map(|tokens| (tokens, TokenCountSource::Provider))
                .or_else(|| estimated_input_tokens.map(|tokens| (tokens, TokenCountSource::Estimated))),
            trim_budget,
            model_window,
        }
    }
}

tokio::task_local! {
    static CAPTURE: (String, Cell<Option<PromptUsage>>);
}

/// Capture only this turn's usage, not calls made by nested tool or SOP turns.
pub async fn capture<T>(turn_id: String, turn: impl Future<Output = T>) -> (T, Option<PromptUsage>) {
    CAPTURE
        .scope((turn_id, Cell::new(None)), async {
            let result = turn.await;
            (result, CAPTURE.with(|(_, latest)| latest.get()))
        })
        .await
}

pub(crate) fn captures_turn(turn_id: &str) -> bool {
    CAPTURE.try_with(|(id, _)| id == turn_id).unwrap_or(false)
}

pub(crate) fn record(turn_id: &str, usage: PromptUsage) {
    let _ = CAPTURE.try_with(|(id, latest)| {
        if id == turn_id {
            latest.set(Some(usage));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prompt_usage_keeps_last_accepted_root_call() {
        let (_, usage) = capture("root".into(), async {
            record("root", PromptUsage::new(None, Some(20), Some(100), Some(150)));
            record("root", PromptUsage::new(Some(42), Some(5), Some(200), Some(250)));
            record("nested", PromptUsage::new(Some(999), None, None, None));
        })
        .await;
        let usage = usage.unwrap();
        assert_eq!(usage.input_tokens, Some((42, TokenCountSource::Provider)));
        assert_eq!(usage.trim_budget, Some(200));
        assert_eq!(usage.model_window, Some(250));
        assert!(!captures_turn("root"));
    }
}
