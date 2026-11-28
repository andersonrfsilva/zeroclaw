mod quota;

use zeroclaw_api::agent::TokenCountSource;
use zeroclaw_config::schema::Config;
use zeroclaw_runtime::agent::context_usage::PromptUsage;
use zeroclaw_runtime::agent::history::estimate_history_tokens;

use super::{
    ChannelRouteSelection, ChannelRuntimeContext, ChatMessage, acquire_persist_lock,
    resolve_channel_context_limits,
};

#[derive(Default)]
pub(super) struct SessionUsage {
    // The same persistence lock protects both history rewrites and this generation.
    pub(super) generation: u64,
    last_prompt: Option<PromptUsage>,
}

pub(super) fn invalidate(session: &mut SessionUsage) {
    session.generation += 1;
    session.last_prompt = None;
}

impl SessionUsage {
    fn record(&mut self, generation: u64, sample: PromptUsage) {
        if self.generation == generation {
            self.last_prompt = Some(sample);
        }
    }
}

pub(super) fn record(ctx: &ChannelRuntimeContext, key: &str, generation: u64, sample: PromptUsage) {
    acquire_persist_lock(ctx, key)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(generation, sample);
}

enum Display {
    Prompt(PromptUsage),
    History(usize),
    Unavailable,
}

impl Display {
    fn from_history(messages: &[ChatMessage], sample: Option<PromptUsage>) -> Self {
        if !messages.is_empty()
            && let Some(sample) = sample.filter(|sample| sample.input_tokens.is_some())
        {
            return Self::Prompt(sample);
        }
        Self::History(estimate_history_tokens(messages))
    }
}

pub(super) async fn response(
    ctx: &ChannelRuntimeContext,
    key: &str,
    config: &Config,
    route: &ChannelRouteSelection,
) -> String {
    let mut reply = context_response(ctx, key, config, route);
    quota::append(&mut reply, ctx).await;
    reply
}

fn context_response(
    ctx: &ChannelRuntimeContext,
    key: &str,
    config: &Config,
    route: &ChannelRouteSelection,
) -> String {
    let lock = acquire_persist_lock(ctx, key);
    let session = lock.lock().unwrap_or_else(|e| e.into_inner());
    let pending_new = ctx
        .pending_new_sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(key);
    let sample = session.last_prompt;
    let display = if pending_new {
        Display::History(0)
    } else {
        let cached = ctx
            .conversation_histories
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peek(key)
            .map(|messages| Display::from_history(messages, sample));
        cached.unwrap_or_else(|| match ctx.session_store.as_deref() {
            Some(store) => store.try_load(key).map_or(Display::Unavailable, |messages| {
                Display::from_history(&messages, sample)
            }),
            None => Display::History(0),
        })
    };
    drop(session);

    let limits = resolve_channel_context_limits(
        config,
        &ctx.agent_alias,
        route,
        ctx.context_token_budget,
    );
    let budget = Some(limits.context_token_budget as u64);
    let window = limits.configured_model_context_window().map(|tokens| tokens as u64);
    match display {
        Display::Prompt(sample) => render_prompt(sample),
        Display::History(0) => "Contexto: vazio".to_string(),
        Display::History(tokens) => context_line(tokens as u64, true, budget, window),
        Display::Unavailable => "Contexto: indisponível".to_string(),
    }
}

fn render_prompt(sample: PromptUsage) -> String {
    let (tokens, source) = sample.input_tokens.expect("a prompt sample has input tokens");
    context_line(tokens, source != TokenCountSource::Provider, sample.trim_budget, sample.model_window)
}

/// One line for WhatsApp: occupied tokens against the compaction budget (or the model window).
/// `~` marks a local estimate instead of the provider's count.
fn context_line(tokens: u64, estimated: bool, budget: Option<u64>, window: Option<u64>) -> String {
    let approx = if estimated { "~" } else { "" };
    match budget.filter(|&b| b > 0).or(window.filter(|&w| w > 0)) {
        Some(total) => format!(
            "Contexto: {approx}{} de {} tokens ({}%)",
            compact(tokens),
            compact(total),
            (u128::from(tokens) * 100 + u128::from(total) / 2) / u128::from(total)
        ),
        None => format!("Contexto: {approx}{} tokens", compact(tokens)),
    }
}

fn compact(n: u64) -> String {
    if n < 1_000 {
        return n.to_string();
    }
    let (value, unit) = if n < 1_000_000 { (n, "mil") } else { (n / 1_000, "mi") };
    let tenths = (value + 50) / 100;
    if tenths % 10 == 0 {
        format!("{} {unit}", tenths / 10)
    } else {
        format!("{},{} {unit}", tenths / 10, tenths % 10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_context_usage_renders_one_line_against_the_budget() {
        let measured = render_prompt(PromptUsage {
            input_tokens: Some((23_207, TokenCountSource::Provider)),
            trim_budget: Some(200_000),
            model_window: Some(500_000),
        });
        assert_eq!(measured, "Contexto: 23,2 mil de 200 mil tokens (12%)");

        let estimated = render_prompt(PromptUsage {
            input_tokens: Some((850, TokenCountSource::Estimated)),
            trim_budget: Some(0),
            model_window: None,
        });
        assert_eq!(estimated, "Contexto: ~850 tokens");
        assert_eq!(context_line(1_200_000, true, None, Some(2_000_000)), "Contexto: ~1,2 mi de 2 mi tokens (60%)");
    }

    #[test]
    fn channel_context_usage_reset_rejects_late_samples_without_touching_another_session() {
        let sample = PromptUsage {
            input_tokens: Some((42, TokenCountSource::Provider)),
            trim_budget: None,
            model_window: None,
        };
        let mut a = SessionUsage::default();
        let mut b = SessionUsage::default();
        a.record(0, sample);
        b.record(0, sample);
        invalidate(&mut a);
        a.record(0, sample);
        assert!(a.last_prompt.is_none());
        assert!(b.last_prompt.is_some());
        a.record(a.generation, sample);
        assert!(a.last_prompt.is_some());
    }
}
