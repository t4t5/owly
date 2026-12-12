//! Desktop notifications (`org.freedesktop.Notifications`) for `owly receive`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use owly_airdrop::proto::messages::Offer;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use zbus::zvariant::Value;

const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

/// How long a call may go unanswered once nothing is gained by waiting: a
/// daemon that hangs is given up on, and said so only in the debug log.
const CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the daemon gets to say what it can do when `owly receive` starts,
/// which may have D-Bus start it first.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How many result notifications may wait for the daemon. With that many
/// waiting it has stopped answering, and further ones are dropped.
const INFO_QUEUE: usize = 16;

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;

    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn close_notification(&self, id: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn notification_closed(&self, id: u32, reason: u32) -> zbus::Result<()>;
}

/// A connection to the session notification daemon (`org.freedesktop.Notifications`).
pub(crate) struct Notifier {
    proxy: NotificationsProxy<'static>,
    body_markup: bool,
    infos: mpsc::Sender<Info>,
}

/// A notification with nothing to answer: a transfer's result.
struct Info {
    summary: String,
    body: String,
    timeout: Duration,
}

/// An Accept/Decline notification, shown and watched by a task of its own.
/// Dropping it takes the notification down.
pub(crate) struct Toast(oneshot::Receiver<bool>);

impl Notifier {
    pub(crate) async fn connect() -> Result<Self, String> {
        Self::connect_on(zbus::Connection::session()).await
    }

    /// On the bus that `bus` connects to, within `CONNECT_TIMEOUT` in all.
    async fn connect_on(
        bus: impl Future<Output = zbus::Result<zbus::Connection>>,
    ) -> Result<Self, String> {
        let daemon = "org.freedesktop.Notifications";
        let connect = async {
            let conn = bus.await.map_err(|e| format!("session D-Bus: {e}"))?;
            let proxy = NotificationsProxy::new(&conn)
                .await
                .map_err(|e| format!("{daemon}: {e}"))?;
            // SEC-4: a daemon that doesn't say whether it reads bodies as
            // markup isn't sent the sender's text, escaped or not.
            let capabilities = proxy
                .get_capabilities()
                .await
                .map_err(|e| format!("{daemon}: {e}"))?;
            Ok((proxy, capabilities.iter().any(|c| c == "body-markup")))
        };
        let (proxy, body_markup) = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .unwrap_or_else(|_| Err(format!("{daemon}: no reply in {CONNECT_TIMEOUT:?}")))?;
        let (infos, queue) = mpsc::channel(INFO_QUEUE);
        let sender = proxy.clone();
        tokio::spawn(send_infos(queue, move |info: Info| {
            let proxy = sender.clone();
            async move {
                let timeout_ms = i32::try_from(info.timeout.as_millis()).unwrap_or(i32::MAX);
                proxy
                    .notify(
                        "owly",
                        0,
                        "network-wireless",
                        &info.summary,
                        &info.body,
                        &[],
                        HashMap::new(),
                        timeout_ms,
                    )
                    .await
            }
        }));
        Ok(Self {
            proxy,
            body_markup,
            infos,
        })
    }

    /// Queues a notification and returns at once: a task sends them, so a
    /// daemon that's slow or hangs holds up nothing here.
    pub(crate) fn notify_info(&self, summary: &str, body: &str, timeout: Duration) {
        let info = Info {
            summary: sanitize_text(summary, 120),
            body: format_body(&sanitize_text(body, 300), self.body_markup),
            timeout,
        };
        queue_info(&self.infos, info);
    }

    /// Asks for an Accept/Decline notification that expires at `deadline`,
    /// without waiting for the daemon: the caller's own prompt and deadline
    /// (ASK-2) go on whether or not it ever answers.
    pub(crate) fn prompt(
        &self,
        sender: &str,
        model: &str,
        offer: &Offer,
        deadline: Instant,
    ) -> Toast {
        let summary = format_prompt_summary(sender);
        let body = format_body(
            &format_offer_summary(sender, model, offer),
            self.body_markup,
        );
        let (answer, toast) = oneshot::channel();
        tokio::spawn(run_prompt(
            self.proxy.clone(),
            summary,
            body,
            deadline,
            answer,
        ));
        Toast(toast)
    }
}

impl Toast {
    /// The button pressed, or `None` once the notification can't answer
    /// any more: it was dismissed, it expired, or the daemon failed.
    pub(crate) async fn answer(&mut self) -> Option<bool> {
        (&mut self.0).await.ok()
    }

    /// A toast whose daemon says nothing until the sender is used.
    #[cfg(test)]
    pub(crate) fn pending() -> (oneshot::Sender<bool>, Self) {
        let (answer, toast) = oneshot::channel();
        (answer, Self(toast))
    }
}

/// Gives a call that's no longer worth waiting for `CALL_TIMEOUT` to finish.
async fn bounded<T>(what: &str, call: impl Future<Output = zbus::Result<T>>) -> Option<T> {
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(e)) => {
            tracing::debug!("{what}: {e}");
            None
        }
        Err(_) => {
            tracing::debug!("{what}: no reply in {CALL_TIMEOUT:?}");
            None
        }
    }
}

fn queue_info(infos: &mpsc::Sender<Info>, info: Info) {
    if infos.try_send(info).is_err() {
        tracing::debug!("notification dropped: {INFO_QUEUE} are waiting for the daemon");
    }
}

/// Sends the queued notifications one at a time, so that they're shown in
/// the order they were queued in, giving up on each after `CALL_TIMEOUT`.
async fn send_infos<F, Fut>(mut queue: mpsc::Receiver<Info>, send: F)
where
    F: Fn(Info) -> Fut,
    Fut: Future<Output = zbus::Result<u32>>,
{
    while let Some(info) = queue.recv().await {
        bounded("Notify", send(info)).await;
    }
}

/// Subscribes to the daemon's signals, then asks for the notification, so
/// that no answer slips by between the two.
async fn show_prompt(
    proxy: &NotificationsProxy<'static>,
    summary: &str,
    body: &str,
    deadline: Instant,
) -> zbus::Result<(u32, ActionInvokedStream, NotificationClosedStream)> {
    let actions = proxy.receive_action_invoked().await?;
    let closed = proxy.receive_notification_closed().await?;
    // What's left of the caller's deadline, and never 0, which asks for a
    // notification that doesn't expire.
    let left = deadline.saturating_duration_since(Instant::now());
    let timeout_ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1);
    let id = proxy
        .notify(
            "owly",
            0,
            "network-wireless",
            summary,
            body,
            &["accept", "Accept", "decline", "Decline"],
            HashMap::new(),
            timeout_ms,
        )
        .await?;
    Ok((id, actions, closed))
}

/// One prompt's notification, from Notify to CloseNotification. It ends when
/// a button is pressed, when the notification closes, or when the `Toast` is
/// dropped: the caller was answered elsewhere, or its deadline passed.
async fn run_prompt(
    proxy: NotificationsProxy<'static>,
    summary: String,
    body: String,
    deadline: Instant,
    mut answer: oneshot::Sender<bool>,
) {
    let show = show_prompt(&proxy, &summary, &body, deadline);
    tokio::pin!(show);
    let shown = tokio::select! {
        shown = &mut show => shown.inspect_err(|e| tracing::debug!("notification prompt: {e}")).ok(),
        // Notify is still out: its reply has the id that takes the
        // notification down, should the daemon get to showing it.
        () = answer.closed() => bounded("notification prompt", &mut show).await,
    };
    let Some((id, mut actions, mut closed)) = shown else {
        return;
    };
    let mut pressed =
        (&mut actions).map(|sig| sig.args().ok().map(|a| (a.id, a.action_key.to_string())));
    let mut gone = (&mut closed).map(|sig| sig.args().ok().map(|a| a.id));
    let (mut actions_done, mut closed_done) = (false, false);
    let decision = tokio::select! {
        decision = wait_prompt_streams(
            id,
            &mut pressed,
            &mut actions_done,
            &mut gone,
            &mut closed_done,
        ) => decision,
        () = answer.closed() => None,
    };
    if let Some(yes) = decision {
        let _ = answer.send(yes);
    }
    if !closed_done {
        bounded("CloseNotification", proxy.close_notification(id)).await;
    }
}

fn handle_action_event(
    id: u32,
    ev: Option<Option<(u32, String)>>,
    actions_done: &mut bool,
) -> Option<bool> {
    match ev {
        Some(Some((sig_id, key))) if sig_id == id => parse_action_key(&key),
        Some(_) => None,
        None => {
            *actions_done = true;
            None
        }
    }
}

async fn wait_prompt_streams<A, C>(
    id: u32,
    actions: &mut A,
    actions_done: &mut bool,
    closed: &mut C,
    closed_done: &mut bool,
) -> Option<bool>
where
    A: Stream<Item = Option<(u32, String)>> + Unpin,
    C: Stream<Item = Option<u32>> + Unpin,
{
    while !*actions_done && !*closed_done {
        tokio::select! {
            biased;
            ev = actions.next() => {
                if let Some(decision) = handle_action_event(id, ev, actions_done) {
                    return Some(decision);
                }
            }
            ev = closed.next() => match ev {
                Some(Some(sig_id)) if sig_id == id => *closed_done = true,
                Some(_) => {}
                None => *closed_done = true,
            },
        }
    }

    // Some notification daemons emit NotificationClosed slightly ahead of
    // ActionInvoked; drain actions briefly so an Accept/Decline click isn't lost,
    // while returning None on plain expiry/dismissal so ASK-2's 15 s deadline stays intact.
    if *closed_done && !*actions_done {
        let deadline = tokio::time::Instant::now() + CLOSE_DRAIN_TIMEOUT;
        while !*actions_done {
            let Ok(ev) = tokio::time::timeout_at(deadline, actions.next()).await else {
                break;
            };
            if let Some(decision) = handle_action_event(id, ev, actions_done) {
                return Some(decision);
            }
        }
    }

    None
}

/// SEC-4: strips control characters and caps length before handing untrusted
/// sender metadata to the desktop notification daemon.
pub(crate) fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_chars));
    let mut prev_space = true;
    for ch in input.chars() {
        let normalized = if ch.is_control() { ' ' } else { ch };
        if normalized.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(normalized);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut truncated: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    truncated.push('…');
    truncated
}

/// Daemons with `body-markup` parse XML-like markup in notification bodies.
/// Escape remotely supplied text when `body-markup` is supported so a sender
/// cannot inject links, images, or misleading formatting.
fn escape_markup(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '\'' => escaped.push_str("&apos;"),
            '"' => escaped.push_str("&quot;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Per the freedesktop Notifications spec, notification summaries are always
/// plain text, so sender metadata is sanitized without XML escaping.
fn format_prompt_summary(sender: &str) -> String {
    format!("AirDrop from {}", sanitize_text(sender, 64))
}

/// Formats a notification body according to whether the daemon advertises the
/// `body-markup` capability.
fn format_body(text: &str, body_markup: bool) -> String {
    if body_markup {
        escape_markup(text)
    } else {
        text.to_string()
    }
}

fn format_offer_summary(sender: &str, model: &str, offer: &Offer) -> String {
    let model = sanitize_text(model, 48);
    let from = if model.is_empty() {
        sanitize_text(sender, 48)
    } else {
        format!("{} ({model})", sanitize_text(sender, 48))
    };
    let what = match offer {
        Offer::Files(files) => match files.as_slice() {
            [] => "no files".to_string(),
            [only] => match only.size {
                Some(bytes) => format!("{} ({bytes} bytes)", sanitize_text(&only.name, 80)),
                None => sanitize_text(&only.name, 80),
            },
            many => format!(
                "{} files (first: {})",
                many.len(),
                sanitize_text(&many[0].name, 60)
            ),
        },
        Offer::Urls(urls) => match urls.as_slice() {
            [] => "link".to_string(),
            [only] => format!("link: {}", sanitize_text(only, 120)),
            many => format!(
                "{} links (first: {})",
                many.len(),
                sanitize_text(&many[0], 80)
            ),
        },
    };
    sanitize_text(&format!("{from}: {what}"), 240)
}

pub(crate) fn format_received_summary(paths: &[PathBuf]) -> String {
    match paths {
        [] => "AirDrop received".to_string(),
        [only] => {
            let name = only
                .file_name()
                .and_then(|n| n.to_str())
                .map_or_else(|| only.display().to_string(), str::to_string);
            let name = sanitize_text(&name, 80);
            match std::fs::metadata(only) {
                Ok(m) if m.is_file() => format!("Saved {name} ({} bytes)", m.len()),
                _ => format!("Saved {name}"),
            }
        }
        many => format!("Saved {} files", many.len()),
    }
}

fn parse_action_key(key: &str) -> Option<bool> {
    match key {
        "accept" => Some(true),
        "decline" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use owly_airdrop::proto::messages::AskFile;

    use super::*;

    #[test]
    fn sanitize_text_strips_controls_and_truncates() {
        assert_eq!(sanitize_text("  hi\x1b[31m\nthere\t ", 40), "hi [31m there");
        assert_eq!(sanitize_text("abcdef", 4), "abc…");
        assert_eq!(sanitize_text("abcd", 4), "abcd");
    }

    #[test]
    fn escape_markup_renders_sender_input_as_text() {
        assert_eq!(
            escape_markup(r#"<a href="https://evil.example">photo & link</a>"#),
            "&lt;a href=&quot;https://evil.example&quot;&gt;photo &amp; link&lt;/a&gt;"
        );
    }

    #[test]
    fn format_offer_summary_handles_files_and_urls() {
        let single = Offer::Files(vec![AskFile {
            name: "photo.jpg".into(),
            file_type: "public.jpeg".into(),
            size: Some(1234),
            bom_path: "./photo.jpg".into(),
            is_directory: false,
        }]);
        assert_eq!(
            format_offer_summary("iPhone", "iPhone16,2", &single),
            "iPhone (iPhone16,2): photo.jpg (1234 bytes)"
        );

        let multi = Offer::Files(vec![
            AskFile {
                name: "one\x07.png".into(),
                file_type: "public.png".into(),
                size: None,
                bom_path: "./one.png".into(),
                is_directory: false,
            },
            AskFile {
                name: "two.png".into(),
                file_type: "public.png".into(),
                size: None,
                bom_path: "./two.png".into(),
                is_directory: false,
            },
        ]);
        assert_eq!(
            format_offer_summary("iPad", "", &multi),
            "iPad: 2 files (first: one .png)"
        );

        let urls = Offer::Urls(vec!["https://example.com/\x1b".into()]);
        assert_eq!(
            format_offer_summary("Mac", "Mac15,9", &urls),
            "Mac (Mac15,9): link: https://example.com/"
        );
    }

    #[test]
    fn format_received_summary_reports_single_and_multiple_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("IMG_0001.jpg");
        std::fs::write(&file, b"hello world").unwrap();
        assert_eq!(
            format_received_summary(std::slice::from_ref(&file)),
            "Saved IMG_0001.jpg (11 bytes)"
        );
        assert_eq!(
            format_received_summary(&[file, dir.path().join("two.jpg")]),
            "Saved 2 files"
        );
        assert_eq!(format_received_summary(&[]), "AirDrop received");
    }

    #[test]
    fn parse_action_key_matches_accept_and_decline() {
        assert_eq!(parse_action_key("accept"), Some(true));
        assert_eq!(parse_action_key("decline"), Some(false));
        assert_eq!(parse_action_key("default"), None);
    }

    #[test]
    fn prompt_summary_is_plain_text_not_markup_escaped() {
        let summary = format_prompt_summary("Alice's & Bob's <iPhone>\x1b");
        assert_eq!(summary, "AirDrop from Alice's & Bob's <iPhone>");
        assert!(!summary.contains("&amp;"));
        assert!(!summary.contains("&apos;"));
    }

    #[test]
    fn format_body_respects_body_markup_capability() {
        let text = r#"Alice's & Bob's <a href="https://evil.example">link</a>"#;
        assert_eq!(format_body(text, false), text);
        assert_eq!(
            format_body(text, true),
            "Alice&apos;s &amp; Bob&apos;s &lt;a href=&quot;https://evil.example&quot;&gt;link&lt;/a&gt;"
        );
    }

    /// A bus or a daemon that never answers costs `owly receive` its
    /// notifications, and `CONNECT_TIMEOUT` of its start.
    #[tokio::test(start_paused = true)]
    async fn connecting_gives_up_on_a_bus_that_never_answers() {
        let start = Instant::now();
        let Err(e) = Notifier::connect_on(std::future::pending()).await else {
            panic!("connected to nothing");
        };
        assert_eq!(e, "org.freedesktop.Notifications: no reply in 5s");
        assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    }

    fn info(summary: &str) -> Info {
        Info {
            summary: summary.into(),
            body: String::new(),
            timeout: Duration::from_secs(5),
        }
    }

    /// A daemon that hangs on one Notify loses that notification alone: the
    /// ones queued behind it are sent after `CALL_TIMEOUT`, in order.
    #[tokio::test(start_paused = true)]
    async fn a_notify_that_hangs_holds_up_the_queue_for_the_call_timeout_only() {
        let (infos, queue) = mpsc::channel(INFO_QUEUE);
        let (sent, mut shown) = mpsc::unbounded_channel();
        tokio::spawn(send_infos(queue, move |info: Info| {
            let sent = sent.clone();
            async move {
                if info.summary == "hangs" {
                    std::future::pending::<()>().await;
                }
                sent.send(info.summary).unwrap();
                Ok(1)
            }
        }));
        let start = Instant::now();
        for summary in ["first", "hangs", "third", "fourth"] {
            queue_info(&infos, info(summary));
        }
        assert_eq!(start.elapsed(), Duration::ZERO);

        assert_eq!(shown.recv().await.unwrap(), "first");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(shown.recv().await.unwrap(), "third");
        assert_eq!(start.elapsed(), CALL_TIMEOUT);
        assert_eq!(shown.recv().await.unwrap(), "fourth");
        assert_eq!(start.elapsed(), CALL_TIMEOUT);
    }

    /// With nothing taking them off the queue, notifications past its length
    /// are dropped, and queueing never waits.
    #[test]
    fn a_full_queue_drops_notifications() {
        let (infos, mut queue) = mpsc::channel(INFO_QUEUE);
        for n in 0..INFO_QUEUE + 5 {
            queue_info(&infos, info(&n.to_string()));
        }
        drop(infos);
        let mut waiting = Vec::new();
        while let Some(info) = queue.blocking_recv() {
            waiting.push(info.summary);
        }
        let kept: Vec<String> = (0..INFO_QUEUE).map(|n| n.to_string()).collect();
        assert_eq!(waiting, kept);
    }

    struct VecStream<T> {
        items: std::collections::VecDeque<T>,
        keep_open: bool,
    }

    impl<T> VecStream<T> {
        fn open(items: impl IntoIterator<Item = T>) -> Self {
            Self {
                items: items.into_iter().collect(),
                keep_open: true,
            }
        }

        fn ended(items: impl IntoIterator<Item = T>) -> Self {
            Self {
                items: items.into_iter().collect(),
                keep_open: false,
            }
        }
    }

    impl<T: Unpin> Stream for VecStream<T> {
        type Item = T;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            match self.items.pop_front() {
                Some(item) => std::task::Poll::Ready(Some(item)),
                None if self.keep_open => std::task::Poll::Pending,
                None => std::task::Poll::Ready(None),
            }
        }
    }

    struct MpscStream<T>(tokio::sync::mpsc::UnboundedReceiver<T>);

    impl<T> Stream for MpscStream<T> {
        type Item = T;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    #[tokio::test]
    async fn wait_prompt_streams_returns_none_on_close_without_action() {
        let mut actions = VecStream::open(Vec::<Option<(u32, String)>>::new());
        let mut closed = VecStream::open([Some(42)]);
        let (mut actions_done, mut closed_done) = (false, false);
        assert_eq!(
            wait_prompt_streams(
                42,
                &mut actions,
                &mut actions_done,
                &mut closed,
                &mut closed_done,
            )
            .await,
            None
        );
        assert!(closed_done);
        assert!(!actions_done);

        let mut ended_actions = VecStream::ended(Vec::<Option<(u32, String)>>::new());
        let mut closed = VecStream::open([Some(42)]);
        let (mut actions_done, mut closed_done) = (false, false);
        assert_eq!(
            wait_prompt_streams(
                42,
                &mut ended_actions,
                &mut actions_done,
                &mut closed,
                &mut closed_done,
            )
            .await,
            None
        );
        assert!(actions_done);
    }

    #[tokio::test]
    async fn wait_prompt_streams_returns_accept_when_action_follows_close() {
        let mut actions = VecStream::open([Some((42, "accept".to_string()))]);
        let mut closed = VecStream::open([Some(42)]);
        let (mut actions_done, mut closed_done) = (false, false);
        assert_eq!(
            wait_prompt_streams(
                42,
                &mut actions,
                &mut actions_done,
                &mut closed,
                &mut closed_done,
            )
            .await,
            Some(true)
        );
        assert!(!closed_done);

        // NotificationClosed arrives before ActionInvoked("accept") within the 200 ms drain window.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut delayed_actions = MpscStream(rx);
        let mut closed = VecStream::open([Some(42)]);
        let (mut actions_done, mut closed_done) = (false, false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = tx.send(Some((42, "accept".to_string())));
        });
        assert_eq!(
            wait_prompt_streams(
                42,
                &mut delayed_actions,
                &mut actions_done,
                &mut closed,
                &mut closed_done,
            )
            .await,
            Some(true)
        );
        assert!(closed_done);
    }

    #[tokio::test]
    async fn wait_prompt_streams_returns_false_on_explicit_decline() {
        let mut actions = VecStream::open([Some((42, "decline".to_string()))]);
        let mut closed = VecStream::open(Vec::<Option<u32>>::new());
        let (mut actions_done, mut closed_done) = (false, false);
        assert_eq!(
            wait_prompt_streams(
                42,
                &mut actions,
                &mut actions_done,
                &mut closed,
                &mut closed_done,
            )
            .await,
            Some(false)
        );
    }

    #[tokio::test]
    async fn wait_prompt_streams_ignores_other_ids_and_unknown_actions() {
        let mut actions = VecStream::open([
            Some((99, "accept".to_string())),
            Some((42, "default".to_string())),
        ]);
        let mut closed = VecStream::open([Some(99), Some(42)]);
        let (mut actions_done, mut closed_done) = (false, false);
        assert_eq!(
            wait_prompt_streams(
                42,
                &mut actions,
                &mut actions_done,
                &mut closed,
                &mut closed_done,
            )
            .await,
            None
        );
        assert!(closed_done);
    }
    // From here on, the calls and signals themselves: this module over a
    // session bus, with a notification daemon that does as each test says.

    const DAEMON: &str = "org.freedesktop.Notifications";
    const DAEMON_PATH: &str = "/org/freedesktop/Notifications";

    /// A session bus of this test's own: a `dbus-daemon` with no services
    /// to start, so that nothing here reaches the desktop's bus or its
    /// notification daemon.
    struct PrivateBus {
        daemon: std::process::Child,
        address: String,
        _dir: tempfile::TempDir,
    }

    impl PrivateBus {
        /// `None` where there's no `dbus-daemon` to run: the test passes,
        /// having tested nothing.
        fn start() -> Option<Self> {
            use std::io::BufRead;

            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("bus.conf");
            std::fs::write(
                &config,
                format!(
                    r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                    dir.path().join("bus").display()
                ),
            )
            .unwrap();
            let mut daemon = match std::process::Command::new("dbus-daemon")
                .arg("--nofork")
                .arg("--print-address")
                .arg(format!("--config-file={}", config.display()))
                .stdout(std::process::Stdio::piped())
                .spawn()
            {
                Ok(daemon) => daemon,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("skipped: no dbus-daemon to run");
                    return None;
                }
                Err(e) => panic!("dbus-daemon: {e}"),
            };
            // The address is printed once the bus listens.
            let mut address = String::new();
            std::io::BufReader::new(daemon.stdout.take().unwrap())
                .read_line(&mut address)
                .unwrap();
            assert!(address.starts_with("unix:path="), "{address:?}");
            Some(Self {
                daemon,
                address: address.trim().into(),
                _dir: dir,
            })
        }

        fn connect(&self) -> impl Future<Output = zbus::Result<zbus::Connection>> + use<> {
            let address = self.address.clone();
            async move {
                zbus::connection::Builder::address(address.as_str())?
                    .build()
                    .await
            }
        }
    }

    impl Drop for PrivateBus {
        fn drop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
        }
    }

    /// What the notification daemon was asked for.
    #[derive(Debug, PartialEq)]
    enum Asked {
        Notify {
            id: u32,
            summary: String,
            body: String,
            actions: Vec<String>,
            expire_timeout: i32,
        },
        Close(u32),
    }

    /// The daemon's side of `org.freedesktop.Notifications`.
    struct FakeDaemon {
        capabilities: &'static [&'static str],
        asked: mpsc::UnboundedSender<Asked>,
        last_id: std::sync::atomic::AtomicU32,
        /// While true, Notify is taken but not answered.
        hold: tokio::sync::watch::Receiver<bool>,
    }

    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl FakeDaemon {
        fn get_capabilities(&self) -> Vec<String> {
            self.capabilities.iter().map(|c| c.to_string()).collect()
        }

        #[allow(clippy::too_many_arguments)]
        async fn notify(
            &self,
            _app_name: String,
            _replaces_id: u32,
            _app_icon: String,
            summary: String,
            body: String,
            actions: Vec<String>,
            _hints: HashMap<String, zbus::zvariant::OwnedValue>,
            expire_timeout: i32,
        ) -> u32 {
            let id = 1 + self
                .last_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = self.asked.send(Asked::Notify {
                id,
                summary,
                body,
                actions,
                expire_timeout,
            });
            let _ = self.hold.clone().wait_for(|hold| !hold).await;
            id
        }

        fn close_notification(&self, id: u32) {
            let _ = self.asked.send(Asked::Close(id));
        }
    }

    /// A private bus with a fake daemon on it and a `Notifier` connected to
    /// it.
    struct Desk {
        notifier: Notifier,
        daemon: zbus::Connection,
        asked: mpsc::UnboundedReceiver<Asked>,
        hold: tokio::sync::watch::Sender<bool>,
        _bus: PrivateBus,
    }

    impl Desk {
        async fn with(capabilities: &'static [&'static str]) -> Option<Self> {
            let bus = PrivateBus::start()?;
            let (asked_tx, asked) = mpsc::unbounded_channel();
            let (hold, held) = tokio::sync::watch::channel(false);
            let daemon = zbus::connection::Builder::address(bus.address.as_str())
                .unwrap()
                .name(DAEMON)
                .unwrap()
                .serve_at(
                    DAEMON_PATH,
                    FakeDaemon {
                        capabilities,
                        asked: asked_tx,
                        last_id: 0.into(),
                        hold: held,
                    },
                )
                .unwrap()
                .build()
                .await
                .unwrap();
            let notifier = Notifier::connect_on(bus.connect()).await.unwrap();
            Some(Self {
                notifier,
                daemon,
                asked,
                hold,
                _bus: bus,
            })
        }

        /// A prompt for a link from `sender`, and its notification's id
        /// once the daemon has been asked for it.
        async fn prompt(&mut self, sender: &str) -> (Toast, u32) {
            let offer = Offer::Urls(vec!["https://example.com/".into()]);
            let deadline = Instant::now() + Duration::from_secs(15);
            let toast = self.notifier.prompt(sender, "iPhone16,2", &offer, deadline);
            match self.asked().await {
                Asked::Notify { id, .. } => (toast, id),
                other => panic!("{other:?}"),
            }
        }

        /// What the daemon is asked next. A test that waits for something
        /// that never comes fails here, not by hanging.
        async fn asked(&mut self) -> Asked {
            tokio::time::timeout(Duration::from_secs(10), self.asked.recv())
                .await
                .expect("the daemon was asked for nothing")
                .unwrap()
        }

        async fn action_invoked(&self, id: u32, key: &str) {
            self.daemon
                .emit_signal(
                    None::<&str>,
                    DAEMON_PATH,
                    DAEMON,
                    "ActionInvoked",
                    &(id, key),
                )
                .await
                .unwrap();
        }

        /// `reason`: 1 expired, 2 dismissed by the user, 3 CloseNotification.
        async fn notification_closed(&self, id: u32, reason: u32) {
            self.daemon
                .emit_signal(
                    None::<&str>,
                    DAEMON_PATH,
                    DAEMON,
                    "NotificationClosed",
                    &(id, reason),
                )
                .await
                .unwrap();
        }
    }

    const ALL: &[&str] = &["actions", "body", "body-markup"];

    #[tokio::test]
    async fn a_button_answers_whichever_side_of_the_close_its_signal_is() {
        let Some(mut desk) = Desk::with(ALL).await else {
            return;
        };

        // ActionInvoked, then NotificationClosed. The notification isn't
        // known to be closed yet when the answer is in, so it's closed.
        let (mut toast, id) = desk.prompt("Jane").await;
        desk.action_invoked(id, "accept").await;
        desk.notification_closed(id, 2).await;
        assert_eq!(toast.answer().await, Some(true));
        assert_eq!(desk.asked().await, Asked::Close(id));

        // NotificationClosed, then ActionInvoked. The two are on streams
        // of their own, so either may be read first.
        let (mut toast, id) = desk.prompt("Jane").await;
        desk.notification_closed(id, 2).await;
        desk.action_invoked(id, "decline").await;
        assert_eq!(toast.answer().await, Some(false));
    }

    #[tokio::test]
    async fn a_notification_that_closes_unanswered_answers_nothing() {
        let Some(mut desk) = Desk::with(ALL).await else {
            return;
        };
        let (mut toast, id) = desk.prompt("Jane").await;

        // Other applications' notifications, and a click on the body.
        desk.action_invoked(id + 7, "accept").await;
        desk.notification_closed(id + 7, 2).await;
        desk.action_invoked(id, "default").await;
        let waited = tokio::time::timeout(Duration::from_millis(300), toast.answer()).await;
        assert!(waited.is_err(), "{waited:?}");

        // Expired.
        desk.notification_closed(id, 1).await;
        assert_eq!(toast.answer().await, None);
    }

    #[tokio::test]
    async fn an_answer_elsewhere_closes_the_notification() {
        let Some(mut desk) = Desk::with(ALL).await else {
            return;
        };
        let (toast, id) = desk.prompt("Jane").await;
        drop(toast);
        assert_eq!(desk.asked().await, Asked::Close(id));

        // Also when Notify's reply, with the id, comes after the answer.
        desk.hold.send(true).unwrap();
        let (toast, id) = desk.prompt("Jane").await;
        drop(toast);
        desk.hold.send(false).unwrap();
        assert_eq!(desk.asked().await, Asked::Close(id));
    }

    /// SEC-4: the sender's text is escaped for a daemon that reads bodies as
    /// markup and for no other, and summaries, which are plain text, never.
    #[tokio::test]
    async fn bodies_are_escaped_for_a_daemon_with_body_markup_only() {
        let sender = "<b>Eve</b> & co";
        for (capabilities, escaped) in [(ALL, true), (&["body"][..], false)] {
            let Some(mut desk) = Desk::with(capabilities).await else {
                return;
            };
            let offer = Offer::Urls(vec!["https://example.com/?a=1&b=2".into()]);
            let deadline = Instant::now() + Duration::from_secs(15);
            let _toast = desk.notifier.prompt(sender, "", &offer, deadline);
            let Asked::Notify {
                summary,
                body,
                actions,
                expire_timeout,
                ..
            } = desk.asked().await
            else {
                panic!("no Notify");
            };
            assert_eq!(summary, "AirDrop from <b>Eve</b> & co");
            assert_eq!(
                body,
                if escaped {
                    "&lt;b&gt;Eve&lt;/b&gt; &amp; co: link: https://example.com/?a=1&amp;b=2"
                } else {
                    "<b>Eve</b> & co: link: https://example.com/?a=1&b=2"
                }
            );
            // A daemon without "actions" is free to ignore them, and its
            // notification still says who is sending what.
            assert_eq!(actions, ["accept", "Accept", "decline", "Decline"]);
            // What's left of the 15 s.
            assert!(
                (14_000..=15_000).contains(&expire_timeout),
                "{expire_timeout}"
            );

            desk.notifier
                .notify_info("AirDrop failed", "<i>why</i>", Duration::from_secs(5));
            let Asked::Notify {
                summary,
                body,
                actions,
                expire_timeout,
                ..
            } = desk.asked().await
            else {
                panic!("no Notify");
            };
            assert_eq!(summary, "AirDrop failed");
            assert_eq!(
                body,
                if escaped {
                    "&lt;i&gt;why&lt;/i&gt;"
                } else {
                    "<i>why</i>"
                }
            );
            assert!(actions.is_empty());
            assert_eq!(expire_timeout, 5000);
        }
    }

    /// A daemon that takes Notify and never answers: nothing waits for it,
    /// the prompt gets no answer from it, and the notifications behind the
    /// one it hung on are sent once that one is given up on.
    #[tokio::test]
    async fn a_daemon_that_never_answers_notify_holds_nothing_up() {
        let Some(mut desk) = Desk::with(ALL).await else {
            return;
        };
        desk.hold.send(true).unwrap();

        let (mut toast, _) = desk.prompt("Jane").await;
        let waited = tokio::time::timeout(Duration::from_millis(300), toast.answer()).await;
        assert!(waited.is_err(), "{waited:?}");
        drop(toast);

        let start = Instant::now();
        for summary in ["first", "second"] {
            desk.notifier
                .notify_info(summary, "", Duration::from_secs(5));
        }
        for expected in ["first", "second"] {
            let Asked::Notify { summary, .. } = desk.asked().await else {
                panic!("no Notify");
            };
            assert_eq!(summary, expected);
        }
        assert!(start.elapsed() >= CALL_TIMEOUT);
    }

    #[tokio::test]
    async fn connecting_fails_where_there_is_no_daemon() {
        let Some(bus) = PrivateBus::start() else {
            return;
        };
        let Err(e) = Notifier::connect_on(bus.connect()).await else {
            panic!("connected to nothing");
        };
        assert!(e.starts_with("org.freedesktop.Notifications: "), "{e}");
    }
}
