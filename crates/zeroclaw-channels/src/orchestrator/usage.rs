mod quota;

use std::fmt::Write;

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

    let mut reply = match display {
        Display::Prompt(sample) => return render_prompt(sample),
        Display::History(0) => "Contexto da conversa: vazio (0 tokens de histórico).\nAinda não há um prompt medido para este contexto.".to_string(),
        Display::History(tokens) => format!(
            "Histórico atual: cerca de {tokens} tokens (fonte: estimativa local).\nNão inclui o prompt de sistema montado em tempo de execução, ferramentas nem memória injetada."
        ),
        Display::Unavailable => "Histórico atual indisponível; não é possível estimar a ocupação.".to_string(),
    };
    let limits = resolve_channel_context_limits(
        config,
        &ctx.agent_alias,
        route,
        ctx.context_token_budget,
    );
    append_limits(
        &mut reply,
        limits.configured_model_context_window().map(|tokens| tokens as u64),
        Some(limits.context_token_budget as u64),
        None,
    );
    reply
}

fn render_prompt(sample: PromptUsage) -> String {
    let (tokens, source) = sample.input_tokens.expect("a prompt sample has input tokens");
    let estimated = source != TokenCountSource::Provider;
    let mut reply = if estimated {
        format!(
            "Último prompt enviado: cerca de {tokens} tokens ocupados na entrada (fonte: estimativa local).\nA estimativa conta as mensagens, incluindo o texto de sistema presente nelas, mas não os esquemas de ferramentas nem ajustes do provedor."
        )
    } else {
        format!("Último prompt enviado: {tokens} tokens ocupados na entrada (fonte: provedor).")
    };
    append_limits(
        &mut reply,
        sample.model_window,
        sample.trim_budget,
        (!estimated).then_some(tokens),
    );
    reply
}

fn append_limits(
    reply: &mut String,
    model_window: Option<u64>,
    trim_budget: Option<u64>,
    measured_tokens: Option<u64>,
) {
    if let Some(window) = model_window.filter(|&window| window > 0) {
        let _ = write!(reply, "\nJanela do modelo: {window} tokens");
        if let Some(tokens) = measured_tokens {
            let tenths = (u128::from(tokens) * 1_000 + u128::from(window) / 2) / u128::from(window);
            let _ = write!(
                reply,
                " ({},{}% ocupados)",
                tenths / 10,
                tenths % 10
            );
        }
        reply.push('.');
    }
    match trim_budget {
        Some(0) => reply.push_str("\nCorte automático de contexto: desativado."),
        Some(budget) => {
            let _ = write!(reply, "\nLimite para corte automático: {budget} tokens.");
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_context_usage_renders_provider_and_estimate_without_inventing_windows() {
        let measured = render_prompt(PromptUsage {
            input_tokens: Some((42, TokenCountSource::Provider)),
            trim_budget: Some(80),
            model_window: Some(100),
        });
        assert!(measured.contains("42 tokens ocupados"));
        assert!(measured.contains("fonte: provedor"));
        assert!(measured.contains("100 tokens (42,0% ocupados)"));
        assert!(measured.contains("Limite para corte automático: 80 tokens"));

        let estimated = render_prompt(PromptUsage {
            input_tokens: Some((13, TokenCountSource::Estimated)),
            trim_budget: Some(0),
            model_window: None,
        });
        assert!(estimated.contains("fonte: estimativa local"));
        assert!(estimated.contains("esquemas de ferramentas"));
        assert!(!estimated.contains('%'));
        assert!(!estimated.contains("Janela do modelo"));
        assert!(estimated.contains("desativado"));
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
