use super::*;

const KEEP_MESSAGES: usize = 20;
pub(super) const SUMMARY_ROLE: &str = "channel_summary";
const INTERRUPTED: &str = "[Session interrupted — not continuing this request]";

fn is_conversation_message(message: &ChatMessage) -> bool {
    matches!(message.role.as_str(), "user" | "assistant" | "tool")
        && !(message.role == "assistant" && message.content == INTERRUPTED)
}

fn keep_from(messages: &[ChatMessage], has_breadcrumb: bool) -> Option<usize> {
    let first = usize::from(has_breadcrumb);
    let mut recent = messages[first..]
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, message)| is_conversation_message(message));
    let (last_kept, _) = recent.nth(KEEP_MESSAGES - 1)?;
    recent.next()?;
    let cut = protect_tool_exchange(messages, first + last_kept, first);
    if messages[first..cut].iter().any(is_conversation_message) {
        Some(cut)
    } else {
        None
    }
}

fn protect_tool_exchange(messages: &[ChatMessage], mut cut: usize, first: usize) -> usize {
    // A retained result needs its assistant call and preceding results.
    while cut > first
        && messages.get(cut).is_some_and(|message| {
            message.role == "tool"
                || (message.role == "user"
                    && zeroclaw_api::tool_carrier::is_prompt_tool_carrier(&message.content))
        })
    {
        cut -= 1;
        while cut > first && messages[cut].role == "system" {
            cut -= 1;
        }
    }
    cut
}

pub(super) fn has_summary(messages: &[ChatMessage]) -> bool {
    messages.iter().any(|message| message.role == SUMMARY_ROLE)
}

pub(super) fn cap_provider_history(messages: &mut Vec<ChatMessage>, cap: usize) {
    let cutoff = if has_summary(messages) {
        messages.iter().enumerate().rev()
            .filter(|(_, message)| is_conversation_message(message))
            .nth(cap.max(KEEP_MESSAGES) - 1)
            .map_or(0, |(index, _)| index)
    } else {
        messages.len().saturating_sub(cap)
    };
    let cutoff = protect_tool_exchange(messages, cutoff, 0);
    if cutoff == 0 {
        return;
    }
    let mut index = 0;
    messages.retain(|message| {
        let keep = index >= cutoff || matches!(message.role.as_str(), "system" | SUMMARY_ROLE);
        index += 1;
        keep
    });
}

pub(super) async fn run(
    ctx: &ChannelRuntimeContext,
    key: &str,
    defaults: &ChannelRuntimeDefaultsSnapshot,
    route: &ChannelRouteSelection,
    cancellation: &CancellationToken,
) -> anyhow::Result<bool> {
    let Some(store) = ctx.session_store.as_ref() else {
        anyhow::bail!("durable session storage is unavailable");
    };
    let persist_lock = acquire_persist_lock(ctx, key);
    let reset_pending = || {
        ctx.pending_new_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key)
    };
    let (original, crumb, cut, generation) = {
        let guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        if reset_pending() || cancellation.is_cancelled() {
            return Ok(false);
        }
        let original = store.try_load(key)?;
        if original.is_empty() {
            return Ok(false);
        }
        let crumb = resolve_cold_crumb_provenance_result(Some(store.as_ref()), key, &original)
            .map_err(|()| anyhow::anyhow!("unreadable trim provenance"))?;
        let crumb = crumb && original[0].role == "user"
            && zeroclaw_runtime::agent::history::is_history_trim_breadcrumb_text(&original[0].content);
        let Some(cut) = keep_from(&original, crumb) else {
            return Ok(false);
        };
        (original, crumb, cut, guard.generation)
    };
    let window = resolve_channel_context_limits(
        defaults.config.as_ref(),
        ctx.agent_alias.as_str(),
        route,
        ctx.context_token_budget,
    )
    .model_context_window;
    let work = async {
        let provider = get_or_create_provider(ctx, &route.model_provider, route.api_key.as_deref(), defaults).await?;
        summarize(&original[usize::from(crumb)..cut], provider.as_ref(), &route.model, window).await
    };
    let summary = tokio::select! {
        biased;
        () = cancellation.cancelled() => anyhow::bail!("compaction cancelled"),
        result = tokio::time::timeout(
            Duration::from_secs(ctx.message_timeout_secs),
            zeroclaw_providers::reliable::scope_primary_provider_and_model(work),
        ) => result??,
    };
    let mut guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
    let current = store.try_load(key)?;
    anyhow::ensure!(
        !cancellation.is_cancelled() && !reset_pending()
            && guard.generation == generation
            && current.len() == original.len()
            && current.iter().zip(&original).all(|(a, b)| a.role == b.role && a.content == b.content),
        "conversation changed during compaction"
    );
    let mut replacement = Vec::with_capacity(original.len() - cut + 1 + usize::from(crumb));
    let mut pending_summary = Some(summary);
    for (index, message) in original.into_iter().enumerate() {
        if index == cut && let Some(content) = pending_summary.take() {
            replacement.push(ChatMessage { role: SUMMARY_ROLE.into(), content });
        }
        if index >= cut || (crumb && index == 0) || message.role == "system" {
            replacement.push(message);
        }
    }
    // JSONL and SQLite replace the transcript atomically. The breadcrumb
    // remains in its original place, so there is no second file to commit.
    store.rewrite_messages_atomically(key, &replacement)?;
    usage::invalidate(&mut guard);
    ctx.history_crumb_flags.lock().unwrap_or_else(|e| e.into_inner()).put(key.to_string(), crumb);
    ctx.conversation_histories.lock().unwrap_or_else(|e| e.into_inner()).put(key.to_string(), replacement);
    Ok(true)
}

async fn summarize(
    prefix: &[ChatMessage],
    provider: &dyn ModelProvider,
    model: &str,
    window: usize,
) -> anyhow::Result<String> {
    // Byte bounds conservatively cover tokenization, JSON escaping, service
    // instructions and generation. Feed every byte, including long tool output.
    let input_limit = (window / 3).min(32_768);
    anyhow::ensure!(input_limit >= 256, "model context window too small for compaction");
    let output_limit = input_limit / 6;
    let mut previous = String::new();
    let mut batch = String::new();
    for message in prefix.iter().filter(|message| message.role != "system") {
        let mut rest = message.content.as_str();
        loop {
            let mut end = rest.len().min((input_limit - 64) / 6);
            while !rest.is_char_boundary(end) {
                end -= 1;
            }
            let (chunk, remaining) = rest.split_at(end);
            let record = serde_json::to_string(&(message.role.as_str(), chunk))?;
            if !batch.is_empty() && batch.len() + record.len() + 1 > input_limit {
                previous = summarize_batch(provider, model, output_limit, &previous, &batch).await?;
                batch.clear();
            }
            batch.push_str(&record);
            batch.push('\n');
            if remaining.is_empty() {
                break;
            }
            rest = remaining;
        }
    }
    summarize_batch(provider, model, output_limit, &previous, &batch).await
}

async fn summarize_batch(
    provider: &dyn ModelProvider,
    model: &str,
    output_limit: usize,
    previous: &str,
    batch: &str,
) -> anyhow::Result<String> {
    let previous = serde_json::to_string(previous)?;
    let request = format!("Summary byte limit: {output_limit}\nPrevious summary: {previous}\nConversation records (JSON lines):\n{batch}");
    let result = zeroclaw_memory::consolidation::summarize_transcript_batch(provider, model, None, &request).await?;
    anyhow::ensure!(result.len() <= output_limit, "transcript summary exceeded its limit");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_compact_keeps_a_tool_call_with_its_results() {
        let mut messages = vec![
            ChatMessage::user("oldest"),
            ChatMessage::assistant("tool call"),
            ChatMessage::tool("first result"),
            ChatMessage::tool("second result"),
        ];
        messages.extend((0..19).map(|_| ChatMessage::assistant("recent")));
        assert_eq!(keep_from(&messages, false), Some(1));
        messages.remove(0);
        assert_eq!(keep_from(&messages, false), None);
    }
}
