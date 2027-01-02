//! Slint UI wiring connecting [`MainWindow`] to [`DesktopController`], the
//! mandatory 1-second [`TickTimer`] (`D-035`), and the optional
//! [`FileDialogPort`] (`D-047`).

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use criptykey_app::{SessionStatus, StatelessRequest};
use criptykey_core::canonical::MAX_PASSPHRASE_BYTES;
use criptykey_core::{CryptoError, TemplateId, CREDENTIAL_PROTOCOL_V1, MANIFEST_PROTOCOL_V1};
use criptykey_manifest::{
    EntryDiffKind, EntryKey, EntryResolution, LineageChoice, ManifestEntry, RotationState,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::conflict_ui::{short_sha256_hex, ConflictSession, EntrySummary};
use crate::controller::{AppMode, DefaultDesktopController};
use crate::dialog::{
    ensure_manifest_extension, DialogKind, DialogOutcome, FileDialogPort, SystemFileDialog,
};
use crate::error::{format_user_error, DesktopError};
use crate::passphrase::{
    clear_sensitive_string, take_passphrase_buffer, PassphraseAccumulator, PushWordError,
};
use crate::tick::{TickTimer, AUTO_CLEAR_NOTICE};

slint::slint! {
    export { MainWindow, ManifestEntryItem, ConflictEntryItem, Stage2SuggestionItem } from "ui/main.slint";
    export { Theme } from "ui/theme.slint";
    export { ButtonVariant, BadgeTone, CardTone, IconKind } from "ui/components.slint";
}

const MASKED_PLACEHOLDER: &str = "••••••••••••";

#[derive(Clone)]
struct ActiveCredentialContext {
    service: String,
    account: String,
    revision: u64,
    template_idx: i32,
}

#[derive(Clone)]
enum PendingModalAction {
    LoadList {
        after_note: Option<ActiveCredentialContext>,
    },
    CreateList {
        initial_note: Option<ActiveCredentialContext>,
    },
    AddEntry {
        key: EntryKey,
        revision: u64,
        template: TemplateId,
        from_sheet: bool,
    },
    StartRotation {
        key: EntryKey,
    },
    ConfirmRotation {
        key: EntryKey,
        from_stage3: bool,
        from_stage2: bool,
    },
    CancelRotation {
        key: EntryKey,
        from_stage3: bool,
        from_stage2: bool,
    },
    ExportBackup {
        dest: PathBuf,
    },
    InspectConflict {
        other_path: PathBuf,
    },
    ApplyConflictResolution,
}

#[derive(Default)]
struct UiViewState {
    context_label: String,
    context_badge: String,
    just_copied: bool,
    active_context: Option<ActiveCredentialContext>,
    pending_modal: Option<PendingModalAction>,
}

const STATUS_EXTRA_SPACE_IGNORED: &str =
    "Espaço extra ignorado — palavras separadas por um único espaço.";
const STATUS_FREE_EXTRA_SPACE: &str =
    "Há espaço extra no início, fim ou repetido. Ele será mantido exatamente como digitado.";
const STATUS_REVEALED_EXTRA_SPACE: &str = "Espaços extras serão ignorados ao ocultar a frase.";
const STATUS_LIMIT_EXCEEDED: &str =
    "Limite máximo da frase atingido. Algumas palavras não couberam.";
const STATUS_LIMIT_REACHED: &str = "Limite máximo da frase atingido.";
const STATUS_REVEALED_LIMIT_REACHED: &str =
    "Limite máximo da frase atingido. Revise antes de ocultar.";
const STATUS_LAST_WORD_REMOVED: &str = "Última palavra removida.";
const STATUS_CLEARED_TO_WORD_MODE: &str = "Campo limpo ao alternar para Por palavras.";
const STATUS_CLEARED_TO_FREE_MODE: &str = "Campo limpo ao alternar para Texto livre.";

struct PassphraseInputState {
    accumulator: PassphraseAccumulator,
    word_mode: bool,
    reveal_active: bool,
    status_text: &'static str,
    status_tone: i32,
}

impl Default for PassphraseInputState {
    fn default() -> Self {
        Self {
            accumulator: PassphraseAccumulator::new(),
            word_mode: true,
            reveal_active: false,
            status_text: "",
            status_tone: 0,
        }
    }
}

impl PassphraseInputState {
    fn set_status(&mut self, text: &'static str, tone: i32) {
        self.status_text = text;
        self.status_tone = tone;
    }

    fn clear_status(&mut self) {
        self.set_status("", 0);
    }

    fn handle_edited(&mut self, raw: &mut String) -> Option<Zeroizing<String>> {
        if !self.word_mode {
            if free_text_has_extra_whitespace(raw) {
                self.set_status(STATUS_FREE_EXTRA_SPACE, 1);
            } else if raw.len() > MAX_PASSPHRASE_BYTES {
                self.set_status(STATUS_LIMIT_REACHED, 1);
            } else {
                self.clear_status();
            }
            clear_sensitive_string(raw);
            return None;
        }

        if self.reveal_active {
            let (has_extra, exceeds) = inspect_revealed_word_mode(raw);
            if exceeds {
                self.set_status(STATUS_REVEALED_LIMIT_REACHED, 1);
            } else if has_extra {
                self.set_status(STATUS_REVEALED_EXTRA_SPACE, 1);
            } else {
                self.clear_status();
            }
            clear_sensitive_string(raw);
            return None;
        }

        if !raw.chars().any(char::is_whitespace) {
            if self.accumulator.total_bytes_with(raw) > MAX_PASSPHRASE_BYTES {
                self.set_status(STATUS_LIMIT_REACHED, 1);
            } else {
                self.clear_status();
            }
            clear_sensitive_string(raw);
            return None;
        }

        let outcome = self.accumulator.ingest_pasted_or_edited_chunk(raw);
        if outcome.hit_limit {
            self.set_status(STATUS_LIMIT_EXCEEDED, 1);
        } else if outcome.had_extra_whitespace {
            self.set_status(STATUS_EXTRA_SPACE_IGNORED, 1);
        } else {
            self.clear_status();
        }
        Some(outcome.remaining_word)
    }

    fn handle_backspace_empty(&mut self) -> bool {
        if !self.word_mode || self.reveal_active {
            return false;
        }
        if self.accumulator.pop_last_word() {
            self.set_status(STATUS_LAST_WORD_REMOVED, 0);
            true
        } else {
            false
        }
    }

    fn handle_reveal_toggled(
        &mut self,
        active: bool,
        current: &mut String,
    ) -> Option<Zeroizing<String>> {
        self.reveal_active = active;
        if !self.word_mode {
            clear_sensitive_string(current);
            return None;
        }

        if active {
            let revealed = self.accumulator.export_revealed_text(current);
            clear_sensitive_string(current);
            let (has_extra, exceeds) = inspect_revealed_word_mode(&revealed);
            if exceeds {
                self.set_status(STATUS_REVEALED_LIMIT_REACHED, 1);
            } else if has_extra {
                self.set_status(STATUS_REVEALED_EXTRA_SPACE, 1);
            } else {
                self.clear_status();
            }
            Some(revealed)
        } else {
            let outcome = self.accumulator.replace_from_revealed_text(current);
            if outcome.hit_limit {
                self.set_status(STATUS_LIMIT_EXCEEDED, 1);
            } else if outcome.had_extra_whitespace {
                self.set_status(STATUS_EXTRA_SPACE_IGNORED, 1);
            } else {
                self.clear_status();
            }
            Some(outcome.remaining_word)
        }
    }

    fn handle_mode_toggle(&mut self, had_field_text: bool) {
        let had_content = !self.accumulator.is_empty() || had_field_text;
        self.accumulator.clear();
        self.word_mode = !self.word_mode;
        self.reveal_active = false;
        if had_content {
            let msg = if self.word_mode {
                STATUS_CLEARED_TO_WORD_MODE
            } else {
                STATUS_CLEARED_TO_FREE_MODE
            };
            self.set_status(msg, 1);
        } else {
            self.clear_status();
        }
    }

    fn take_for_unlock(
        &mut self,
        current: &mut String,
    ) -> Result<Zeroizing<Vec<u8>>, PushWordError> {
        let result = if !self.word_mode {
            self.accumulator.clear();
            Ok(take_passphrase_buffer(current))
        } else if self.reveal_active {
            let outcome = self.accumulator.replace_from_revealed_text(current);
            if outcome.hit_limit {
                self.accumulator.clear();
                Err(PushWordError::LimitExceeded)
            } else {
                let mut remaining = String::from(outcome.remaining_word.as_str());
                let taken = self.accumulator.take_with_current(&mut remaining);
                clear_sensitive_string(&mut remaining);
                taken
            }
        } else {
            self.accumulator.take_with_current(current)
        };
        clear_sensitive_string(current);
        self.accumulator.clear();
        self.reveal_active = false;
        self.clear_status();
        result
    }

    fn reset(&mut self) {
        self.accumulator.clear();
        self.reveal_active = false;
        self.clear_status();
    }

    fn reset_with_mode(&mut self, word_mode: bool) {
        self.reset();
        self.word_mode = word_mode;
    }
}

fn free_text_has_extra_whitespace(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    let mut prev_ws = false;
    let mut first = true;
    while let Some(ch) = chars.next() {
        let is_ws = ch.is_whitespace();
        if first && is_ws {
            return true;
        }
        first = false;
        if is_ws && (ch != ' ' || prev_ws || chars.peek().is_none()) {
            return true;
        }
        prev_ws = is_ws;
    }
    false
}

/// Checks whether revealed text in "Por palavras" mode contains extra whitespace
/// (allowing a single trailing ASCII space, which `export_revealed_text` emits
/// when no incomplete word is in progress) or exceeds [`MAX_PASSPHRASE_BYTES`]
/// once normalized with single spaces.
fn inspect_revealed_word_mode(text: &str) -> (bool, bool) {
    let mut has_extra = false;
    let mut normalized_len = 0usize;
    let mut word_count = 0usize;
    let mut chars = text.char_indices().peekable();

    while let Some(&(_, ch)) = chars.peek() {
        if ch.is_whitespace() {
            has_extra = true;
            chars.next();
        } else {
            break;
        }
    }

    while let Some((start, _)) = chars.peek().copied() {
        let mut end = text.len();
        while let Some(&(idx, ch)) = chars.peek() {
            if ch.is_whitespace() {
                end = idx;
                break;
            }
            chars.next();
        }
        let word_len = end - start;
        if word_count > 0 {
            normalized_len = normalized_len.saturating_add(1);
        }
        normalized_len = normalized_len.saturating_add(word_len);
        word_count += 1;

        let mut ws_count = 0usize;
        let mut non_space = false;
        while let Some(&(_, ch)) = chars.peek() {
            if ch.is_whitespace() {
                ws_count += 1;
                if ch != ' ' {
                    non_space = true;
                }
                chars.next();
            } else {
                break;
            }
        }
        if ws_count > 1 || non_space {
            has_extra = true;
        }
    }

    (has_extra, normalized_len > MAX_PASSPHRASE_BYTES)
}

fn sync_passphrase_ui(window: &MainWindow, state: &PassphraseInputState) {
    window.set_passphrase_word_count(state.accumulator.word_count() as i32);
    window.set_passphrase_word_mode(state.word_mode);
    window.set_passphrase_reveal_active(state.reveal_active);
    window.set_passphrase_status_text(state.status_text.into());
    window.set_passphrase_status_tone(state.status_tone);
    let has_content = !state.accumulator.is_empty() || !window.get_master_passphrase().is_empty();
    window.set_passphrase_show_clear(has_content);
}

fn modal_passphrase_has_value(state: &PassphraseInputState, current: &str) -> bool {
    if state.word_mode {
        if state.reveal_active {
            !current.trim().is_empty()
        } else {
            !state.accumulator.is_empty() || !current.trim().is_empty()
        }
    } else {
        !current.is_empty()
    }
}

fn sync_modal_path_ui(window: &MainWindow) {
    let has_path = !window.get_manifest_path().trim().is_empty();
    window.set_modal_has_path(has_path);
}

fn sync_modal_passphrase_ui(window: &MainWindow, state: &PassphraseInputState) {
    window.set_modal_passphrase_word_count(state.accumulator.word_count() as i32);
    window.set_modal_passphrase_word_mode(state.word_mode);
    window.set_modal_passphrase_reveal_active(state.reveal_active);
    window.set_modal_passphrase_status_text(state.status_text.into());
    window.set_modal_passphrase_status_tone(state.status_tone);
    let current = window.get_modal_passphrase();
    let has_content = !state.accumulator.is_empty() || !current.is_empty();
    window.set_modal_passphrase_show_clear(has_content);
    window.set_modal_has_passphrase(modal_passphrase_has_value(state, current.as_str()));
}

fn template_from_index(idx: i32) -> TemplateId {
    match idx {
        1 => TemplateId::AlphanumericV1,
        2 => TemplateId::NumericV1,
        _ => TemplateId::StandardV1,
    }
}

fn template_label_from_id(template: TemplateId) -> &'static str {
    match template {
        TemplateId::StandardV1 => "Padrão",
        TemplateId::AlphanumericV1 => "Letras e números",
        TemplateId::NumericV1 => "Só números (PIN)",
    }
}

fn template_short_label(template: TemplateId) -> &'static str {
    match template {
        TemplateId::StandardV1 => "Padrão",
        TemplateId::AlphanumericV1 => "Alfanumérico",
        TemplateId::NumericV1 => "PIN",
    }
}

fn template_label_from_str(raw: &str) -> &'static str {
    match TemplateId::parse(raw) {
        Ok(id) => template_label_from_id(id),
        Err(_) => "Formato personalizado",
    }
}

fn template_index_from_str(raw: &str) -> i32 {
    match TemplateId::parse(raw) {
        Ok(TemplateId::AlphanumericV1) => 1,
        Ok(TemplateId::NumericV1) => 2,
        _ => 0,
    }
}

fn format_list_pill_label(total: usize, pending: usize, has_conflict: bool) -> String {
    if has_conflict {
        return "Lista · atenção".to_owned();
    }
    if total == 0 {
        return "Lista vazia".to_owned();
    }
    let base = if total == 1 {
        "1 conta".to_owned()
    } else {
        format!("{total} contas")
    };
    if pending == 0 {
        base
    } else if pending == 1 {
        format!("{base} · 1 troca")
    } else {
        format!("{base} · {pending} trocas")
    }
}

fn format_pending_banner(entry: &EntrySummary) -> String {
    match entry.pending_revision {
        Some(rev) => format!(
            "Troca em andamento · indo para a {}",
            format_revision_human(rev)
        ),
        None => "Troca em andamento".to_owned(),
    }
}

fn find_matching_entry<'a>(
    entries: &'a [EntrySummary],
    service: &str,
    account: &str,
) -> Option<(usize, &'a EntrySummary)> {
    let key = EntryKey::new(service, account, CREDENTIAL_PROTOCOL_V1).ok()?;
    entries.iter().enumerate().find(|(_, e)| e.key == key)
}

/// Computes account suggestions for Stage 2:
/// - When `picker_open` is `false` and both inputs are empty, stays hidden (zero clutter).
/// - When `picker_open` is `true`, lists all matching accounts (or all accounts when empty).
/// - When typing with `picker_open == false`, filters up to 5 accounts as autocomplete,
///   hiding automatically once an exact match is filled in both fields.
fn compute_stage2_suggestions(
    entries: &[EntrySummary],
    service_filter: &str,
    account_filter: &str,
    picker_open: bool,
) -> Vec<Stage2SuggestionItem> {
    let svc_q = service_filter.trim().to_lowercase();
    let acc_q = account_filter.trim().to_lowercase();
    let has_filter = !svc_q.is_empty() || !acc_q.is_empty();

    if !picker_open && !has_filter {
        return Vec::new();
    }

    let limit = if picker_open { entries.len() } else { 5 };

    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            if !has_filter {
                return true;
            }
            let svc = e.key.service_id().to_lowercase();
            let acc = e.key.account_id().to_lowercase();
            let svc_ok = svc_q.is_empty() || svc.contains(&svc_q);
            let acc_ok = acc_q.is_empty() || acc.contains(&acc_q);
            if svc_ok && acc_ok {
                picker_open || !(svc == svc_q && acc == acc_q)
            } else {
                false
            }
        })
        .take(limit)
        .map(|(i, e)| Stage2SuggestionItem {
            index: i as i32,
            service: e.key.service_id().into(),
            account: e.key.account_id().into(),
            revision_label: format_revision_human(e.confirmed_revision).into(),
            has_pending: e.pending_revision.is_some(),
        })
        .collect()
}

fn optional_rotation_template(idx: i32) -> Option<TemplateId> {
    match idx {
        1 => Some(TemplateId::StandardV1),
        2 => Some(TemplateId::AlphanumericV1),
        3 => Some(TemplateId::NumericV1),
        _ => None,
    }
}

fn parse_revision(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| "Versão inválida. Informe um número inteiro positivo ou zero.".to_owned())
}

fn format_revision_human(rev: u64) -> String {
    format!("{}ª senha", u128::from(rev) + 1)
}

fn format_revision_settings_hint(raw_rev: &str) -> String {
    let trimmed = raw_rev.trim();
    let rev = if trimmed.is_empty() {
        Some(0)
    } else {
        trimmed.parse::<u64>().ok()
    };
    match rev {
        Some(r) => format!("{} · índice {r}", format_revision_human(r)),
        None => "Informe zero ou um número inteiro positivo.".to_owned(),
    }
}

fn format_settings_chip(template_idx: i32, raw_rev: &str) -> String {
    let tpl = template_short_label(template_from_index(template_idx));
    let trimmed = raw_rev.trim();
    let rev = if trimmed.is_empty() {
        Some(0)
    } else {
        trimmed.parse::<u64>().ok()
    };
    match rev {
        Some(0) | None => tpl.to_owned(),
        Some(r) => format!("{tpl} · {}", format_revision_human(r)),
    }
}

fn take_ui_passphrase(get: impl FnOnce() -> SharedString, clear: impl FnOnce()) -> String {
    let value = get().to_string();
    clear();
    value
}

fn short_id_hex(id: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(12);
    for &b in &id[..6] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn format_entry_state_human(entry: Option<&ManifestEntry>) -> String {
    match entry {
        None => "Ausente".to_owned(),
        Some(e) => {
            let tpl = template_label_from_id(e.confirmed_template());
            let confirmed_label = format_revision_human(e.confirmed_revision());
            match e.rotation_state() {
                RotationState::Idle => format!("{confirmed_label} · {tpl}"),
                RotationState::Pending(p) => {
                    let ptpl = template_label_from_id(p.pending_template());
                    let pending_label = format_revision_human(p.pending_revision());
                    format!("{confirmed_label} · {tpl} → {pending_label} · {ptpl}")
                }
            }
        }
    }
}

fn format_accounts_summary(total: usize, pending: usize) -> String {
    if total == 0 {
        return "Nenhuma conta ainda".to_owned();
    }
    let accounts_part = if total == 1 {
        "1 conta".to_owned()
    } else {
        format!("{total} contas")
    };
    if pending == 0 {
        accounts_part
    } else if pending == 1 {
        format!("{accounts_part} · 1 troca em andamento")
    } else {
        format!("{accounts_part} · {pending} trocas em andamento")
    }
}

fn set_feedback(window: &MainWindow, msg: impl Into<SharedString>, is_error: bool) {
    window.set_feedback_message(msg.into());
    window.set_feedback_is_error(is_error);
}

fn set_sheet_feedback(window: &MainWindow, msg: impl Into<SharedString>, is_error: bool) {
    window.set_sheet_feedback_message(msg.into());
    window.set_sheet_feedback_is_error(is_error);
}

fn set_modal_feedback(window: &MainWindow, msg: impl Into<SharedString>, is_error: bool) {
    window.set_modal_feedback_message(msg.into());
    window.set_modal_feedback_is_error(is_error);
}

fn open_modal(
    window: &MainWindow,
    view: &mut UiViewState,
    modal_pass: &mut PassphraseInputState,
    session_word_mode: bool,
    action: PendingModalAction,
    title: &str,
    summary: String,
    primary_label: &str,
    allow_setup_switch: bool,
) {
    let kind = match &action {
        PendingModalAction::LoadList { .. } => 1,
        PendingModalAction::CreateList { .. } => 2,
        PendingModalAction::AddEntry { .. } => 3,
        PendingModalAction::StartRotation { .. } => 4,
        PendingModalAction::ConfirmRotation { .. } => 5,
        PendingModalAction::CancelRotation { .. } => 6,
        PendingModalAction::ExportBackup { .. } => 7,
        PendingModalAction::InspectConflict { .. } => 8,
        PendingModalAction::ApplyConflictResolution => 9,
    };
    view.pending_modal = Some(action);
    window.set_modal_passphrase("".into());
    modal_pass.reset_with_mode(session_word_mode);
    sync_modal_passphrase_ui(window, modal_pass);
    window.set_modal_action_kind(kind);
    window.set_modal_title(title.into());
    window.set_modal_summary(summary.into());
    window.set_modal_primary_label(primary_label.into());
    window.set_modal_allow_setup_switch(allow_setup_switch);
    window.set_modal_help_expanded(false);
    window.set_modal_rotation_template(0);
    sync_modal_path_ui(window);
    set_modal_feedback(window, "", false);
}

fn close_modal(window: &MainWindow, view: &mut UiViewState, modal_pass: &mut PassphraseInputState) {
    view.pending_modal = None;
    window.set_modal_action_kind(0);
    window.set_modal_allow_setup_switch(false);
    window.set_modal_help_expanded(false);
    window.set_modal_has_path(false);
    window.set_modal_has_passphrase(false);
    window.set_modal_rotation_template(0);
    window.set_modal_passphrase("".into());
    modal_pass.reset();
    sync_modal_passphrase_ui(window, modal_pass);
    set_modal_feedback(window, "", false);
}

fn sync_window(
    window: &MainWindow,
    ctrl: &mut DefaultDesktopController,
    view: &mut UiViewState,
    modal_pass: &mut PassphraseInputState,
) {
    let (status_code, status_label) = match ctrl.status() {
        SessionStatus::Locked => (0, "Bloqueado"),
        SessionStatus::Unlocked => (1, "Desbloqueado"),
        SessionStatus::Expired => (2, "Expirado"),
    };
    window.set_session_status_code(status_code);
    window.set_session_status(status_label.into());

    if status_code != 1 {
        view.just_copied = false;
        view.context_label.clear();
        view.context_badge.clear();
        view.active_context = None;
        window.set_stage2_picker_open(false);
        window.set_accounts_sheet_open(false);
        close_modal(window, view, modal_pass);
    }

    let raw_stateless_rev = window.get_stateless_revision();
    let parsed_stateless_rev = raw_stateless_rev.trim().parse::<u64>().unwrap_or(0);
    window.set_stateless_revision_gt_zero(parsed_stateless_rev > 0);
    window.set_settings_chip_label(
        format_settings_chip(window.get_stateless_template(), raw_stateless_rev.as_str()).into(),
    );
    window.set_stateless_revision_hint(
        format_revision_settings_hint(raw_stateless_rev.as_str()).into(),
    );

    let add_rev_num = window.get_add_revision_num().max(0) as u64;
    window.set_add_revision_label(format_revision_human(add_rev_num).into());

    match ctrl.clipboard_clear_alert() {
        Some(_) => {
            window.set_clipboard_clear_alert(
                "Não conseguimos limpar sua área de transferência. A senha copiada pode continuar lá.".into(),
            );
        }
        None => {
            window.set_clipboard_clear_alert("".into());
        }
    }

    window.set_clipboard_countdown_total(ctrl.clipboard_clear_total_secs().unwrap_or(30) as i32);
    window.set_clipboard_countdown_secs(ctrl.clipboard_clear_remaining_secs().unwrap_or(0) as i32);

    let visible = ctrl.is_credential_visible();
    match ctrl.current_credential() {
        Ok(Some(cred)) => {
            window.set_has_credential(true);
            window.set_credential_visible(visible);
            window.set_credential_context_label(view.context_label.as_str().into());
            window.set_credential_context_badge(view.context_badge.as_str().into());
            window.set_credential_just_copied(view.just_copied);
            if visible {
                window.set_credential_display(cred.as_str().into());
            } else {
                window.set_credential_display(MASKED_PLACEHOLDER.into());
            }
        }
        Ok(None) | Err(_) => {
            view.just_copied = false;
            view.active_context = None;
            window.set_has_credential(false);
            window.set_credential_visible(false);
            window.set_credential_display("".into());
            window.set_credential_just_copied(false);
            window.set_stage3_in_list(false);
            window.set_stage3_has_pending(false);
            window.set_stage3_pending_label("".into());
        }
    }

    let has_save_conflict = ctrl.last_conflict().is_some();

    // ---- Loaded account list state ----
    match ctrl.loaded_manifest() {
        Some(loaded) => {
            window.set_has_manifest_loaded(true);
            let entries = ctrl.manifest_entries();
            let pending_count = ctrl.pending_entry_count();
            window
                .set_manifest_summary(format_accounts_summary(entries.len(), pending_count).into());
            window.set_stage2_list_pill_label(
                format_list_pill_label(entries.len(), pending_count, has_save_conflict).into(),
            );
            window.set_stage2_list_pill_warning(has_save_conflict || pending_count > 0);

            // Stage 2 account picker / autocomplete & pending rotation status
            let svc_input = window.get_stateless_service();
            let acc_input = window.get_stateless_account();
            let picker_open = window.get_stage2_picker_open();
            let suggestions = compute_stage2_suggestions(
                &entries,
                svc_input.as_str(),
                acc_input.as_str(),
                picker_open,
            );
            window.set_stage2_suggestions(ModelRc::new(VecModel::from(suggestions)));

            match find_matching_entry(&entries, svc_input.as_str(), acc_input.as_str()) {
                Some((_, matched)) if matched.pending_revision.is_some() => {
                    window.set_stage2_matched_has_pending(true);
                    window.set_stage2_matched_pending_label(format_pending_banner(matched).into());
                }
                _ => {
                    window.set_stage2_matched_has_pending(false);
                    window.set_stage2_matched_pending_label("".into());
                }
            }

            // Stage 3 context match against loaded list
            if let Some(ctx) = &view.active_context {
                match find_matching_entry(&entries, &ctx.service, &ctx.account) {
                    Some((_, matched)) => {
                        window.set_stage3_in_list(true);
                        if matched.pending_revision.is_some() {
                            window.set_stage3_has_pending(true);
                            window.set_stage3_pending_label(format_pending_banner(matched).into());
                        } else {
                            window.set_stage3_has_pending(false);
                            window.set_stage3_pending_label("".into());
                        }
                    }
                    None => {
                        window.set_stage3_in_list(false);
                        window.set_stage3_has_pending(false);
                        window.set_stage3_pending_label("".into());
                    }
                }
            }

            let items: Vec<ManifestEntryItem> = entries
                .into_iter()
                .enumerate()
                .map(|(i, e)| ManifestEntryItem {
                    index: i as i32,
                    service: e.key.service_id().into(),
                    account: e.key.account_id().into(),
                    confirmed_revision: format_revision_human(e.confirmed_revision).into(),
                    confirmed_template_label: template_label_from_str(&e.confirmed_template).into(),
                    has_pending: e.pending_revision.is_some(),
                    pending_revision: e
                        .pending_revision
                        .map(format_revision_human)
                        .unwrap_or_default()
                        .into(),
                    pending_template_label: e
                        .pending_template
                        .as_deref()
                        .map(template_label_from_str)
                        .unwrap_or_default()
                        .into(),
                })
                .collect();
            window.set_manifest_entries(ModelRc::new(VecModel::from(items)));

            let manifest_id_hex = short_id_hex(loaded.manifest().manifest_id());
            let mut tech_manifest = format!(
                "Lista carregada — manifest_generation: {} | manifest_id: {}… | entradas: {} | pendências: {}",
                loaded.loaded_generation(),
                manifest_id_hex,
                loaded.manifest().entries().len(),
                pending_count
            );
            if !loaded.manifest().entries().is_empty() {
                let ids: Vec<String> = loaded
                    .manifest()
                    .entries()
                    .iter()
                    .take(8)
                    .map(|entry| format!("{}…", short_id_hex(entry.entry_id())))
                    .collect();
                tech_manifest.push_str(&format!(" | entry_id (amostra): {}", ids.join(", ")));
            }
            window.set_tech_manifest_info(tech_manifest.into());
        }
        None => {
            window.set_has_manifest_loaded(false);
            window.set_accounts_sheet_open(false);
            window.set_stage2_picker_open(false);
            window.set_manifest_summary("".into());
            window.set_stage2_list_pill_label("".into());
            window.set_stage2_list_pill_warning(false);
            window.set_manifest_entries(ModelRc::new(VecModel::from(Vec::new())));
            window.set_tech_manifest_info("".into());
            window.set_stage2_suggestions(ModelRc::new(VecModel::from(Vec::new())));
            window.set_stage2_matched_has_pending(false);
            window.set_stage2_matched_pending_label("".into());
            window.set_stage3_in_list(false);
            window.set_stage3_has_pending(false);
            window.set_stage3_pending_label("".into());
        }
    }

    // ---- Save conflict banner ----
    let mut tech_conflict_parts = Vec::new();
    match ctrl.last_conflict() {
        Some(report) => {
            window.set_has_save_conflict(true);
            window.set_save_conflict_summary(
                "Esta lista mudou antes de salvarmos. Nada foi sobrescrito — compare as duas cópias abaixo.".into(),
            );
            let expected_hex = short_sha256_hex(report.expected_sha256());
            let observed_hex = report
                .observed_sha256()
                .map(short_sha256_hex)
                .unwrap_or_else(|| "ausente".to_owned());
            tech_conflict_parts.push(format!(
                "Conflito ao salvar — reason: {} | expected_gen: {} | local_gen: {} | SHA-256 esperado: {}… | observado: {}…",
                report.reason(),
                report.expected_generation(),
                report.local_generation(),
                expected_hex,
                observed_hex
            ));
        }
        None => {
            window.set_has_save_conflict(false);
            window.set_save_conflict_summary("".into());
        }
    }

    // ---- Active conflict comparison session ----
    match ctrl.conflict_session() {
        Some(session) => {
            let diff = session.diff();
            window.set_has_conflict_session(true);
            window.set_conflict_same_lineage(diff.same_manifest_id());
            window.set_conflict_lineage_choice(match session.lineage_choice() {
                None => 0,
                Some(LineageChoice::KeepLocal) => 1,
                Some(LineageChoice::KeepRemote) => 2,
            });
            let unchanged = diff.unchanged_count();
            let conflict_count = diff.conflicts().len();
            let unchanged_label = if unchanged == 1 {
                "1 igual".to_owned()
            } else {
                format!("{unchanged} iguais")
            };
            let diff_label = if conflict_count == 1 {
                "1 diferença".to_owned()
            } else {
                format!("{conflict_count} diferenças")
            };
            window.set_conflict_diff_summary(format!("{unchanged_label} · {diff_label}").into());

            tech_conflict_parts.push(format!(
                "Comparação — local_gen: {} | remote_gen: {} | {} | mesmo manifest_id: {}",
                diff.local_generation(),
                diff.remote_generation(),
                ConflictSession::generation_relation_label(diff.generation_relation()),
                diff.same_manifest_id()
            ));

            let conflict_items: Vec<ConflictEntryItem> = diff
                .conflicts()
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let (kind_code, kind_label, diff_fields) = match c.kind() {
                        EntryDiffKind::OnlyInLocal => (0, "Só nesta", String::new()),
                        EntryDiffKind::OnlyInRemote => (1, "Só na outra", String::new()),
                        EntryDiffKind::Modified(fields) => {
                            let mut parts = Vec::new();
                            if fields.confirmed_revision_differs {
                                parts.push("versão");
                            }
                            if fields.confirmed_template_differs {
                                parts.push("formato");
                            }
                            if fields.pending_state_differs {
                                parts.push("troca em andamento");
                            }
                            if fields.entry_id_differs {
                                parts.push("identificador interno");
                            }
                            (2, "Diferente", parts.join(", "))
                        }
                    };
                    let decision = session.decision_for(c.key());
                    let choice_code = match decision.map(|d| d.choice()) {
                        None => 0,
                        Some(EntryResolution::KeepLocal) => 1,
                        Some(EntryResolution::KeepRemote) => 2,
                        Some(EntryResolution::Remove) => 3,
                    };
                    let needs_pending_ack = decision
                        .map(|d| ConflictSession::would_discard_pending(c, d.choice()))
                        .unwrap_or(false);
                    let pending_ack = decision
                        .map(|d| d.acknowledges_pending_discard())
                        .unwrap_or(false);

                    ConflictEntryItem {
                        index: i as i32,
                        service: c.key().service_id().into(),
                        account: c.key().account_id().into(),
                        kind_label: kind_label.into(),
                        kind_code,
                        diff_fields: diff_fields.into(),
                        local_summary: format_entry_state_human(c.local_entry()).into(),
                        remote_summary: format_entry_state_human(c.remote_entry()).into(),
                        choice_code,
                        needs_pending_ack,
                        pending_ack,
                    }
                })
                .collect();
            window.set_conflict_entries(ModelRc::new(VecModel::from(conflict_items)));
            window.set_conflict_ready_to_apply(session.is_ready_to_apply());
        }
        None => {
            window.set_has_conflict_session(false);
            window.set_conflict_diff_summary("".into());
            window.set_conflict_same_lineage(true);
            window.set_conflict_lineage_choice(0);
            window.set_conflict_entries(ModelRc::new(VecModel::from(Vec::new())));
            window.set_conflict_ready_to_apply(false);
        }
    }

    // ---- Layer 2: Technical details / About this version ----
    let selected_tpl = template_from_index(window.get_stateless_template());
    window.set_tech_protocol_info(
        format!(
            "Protocolos aprovados pelo mantenedor (sem auditoria externa independente): {CREDENTIAL_PROTOCOL_V1} (derivação determinística) · {MANIFEST_PROTOCOL_V1} (lista cifrada). Referências: D-035, D-040–D-044, D-048."
        )
        .into(),
    );
    window.set_tech_selected_template_id(selected_tpl.as_str().into());
    window.set_tech_conflict_info(tech_conflict_parts.join(" | ").into());

    let backend_info = match ctrl.clipboard_clear_alert() {
        Some(alert) => format!(
            "Área de transferência (backend): {} | último erro ao limpar: {}",
            ctrl.clipboard().backend_kind(),
            alert.error
        ),
        None => format!(
            "Área de transferência (backend): {} (write-only)",
            ctrl.clipboard().backend_kind()
        ),
    };
    window.set_tech_clipboard_backend(backend_info.into());
    window.set_tech_memory_note(
        "Nota de memória: no modo Por palavras, o acumulador pré-aloca Zeroizing<Vec<u8>> (1024 bytes) e o campo é limpo ao desbloquear, confirmar, bloquear, alternar modo ou expirar. Ao revelar a frase completa, o texto passa temporariamente por SharedString/TextInput; buffers da UI, IME e SO permanecem best-effort."
            .into(),
    );
}

fn handle_dialog_pick(
    dialog: &dyn FileDialogPort,
    kind: DialogKind,
    current: &str,
) -> DialogOutcome<String> {
    let suggested = if current.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(current.trim()))
    };
    match dialog.pick_path(kind, suggested.as_deref()) {
        DialogOutcome::Selected(path) => {
            DialogOutcome::Selected(path.to_string_lossy().into_owned())
        }
        DialogOutcome::Cancelled => DialogOutcome::Cancelled,
        DialogOutcome::Unavailable(notice) => DialogOutcome::Unavailable(notice),
    }
}

/// Runs the Slint desktop application loop with the real 1-second `tick()`
/// timer (`D-035`) and `SystemFileDialog` (`D-047`).
pub fn run_desktop() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;
    let controller = Rc::new(RefCell::new(DefaultDesktopController::new_native()));
    let view_state = Rc::new(RefCell::new(UiViewState::default()));
    let pass_state = Rc::new(RefCell::new(PassphraseInputState::default()));
    let modal_pass_state = Rc::new(RefCell::new(PassphraseInputState::default()));
    let dialog: Rc<dyn FileDialogPort> = Rc::new(SystemFileDialog::new());

    window.set_auto_clear_notice(AUTO_CLEAR_NOTICE.into());
    sync_passphrase_ui(&window, &pass_state.borrow());
    sync_modal_passphrase_ui(&window, &modal_pass_state.borrow());
    sync_window(
        &window,
        &mut controller.borrow_mut(),
        &mut view_state.borrow_mut(),
        &mut modal_pass_state.borrow_mut(),
    );

    // Mandatory 1-second periodic tick timer (D-035).
    let _tick_timer = {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        TickTimer::start(move || {
            let mut ctrl = ctrl.borrow_mut();
            let prev_status = ctrl.status();
            let was_counting_down = ctrl.clipboard_clear_remaining_secs().is_some();
            ctrl.tick();
            let session_ended =
                prev_status == SessionStatus::Unlocked && ctrl.status() != SessionStatus::Unlocked;
            let auto_cleared_after_copy = was_counting_down
                && ctrl.status() == SessionStatus::Unlocked
                && ctrl.current_credential().ok().flatten().is_none()
                && ctrl.clipboard_clear_alert().is_none();
            if let Some(win) = weak.upgrade() {
                if session_ended {
                    win.set_master_passphrase("".into());
                    let mut ps = pass.borrow_mut();
                    ps.reset();
                    sync_passphrase_ui(&win, &ps);
                }
                if auto_cleared_after_copy {
                    set_feedback(
                        &win,
                        "Senha limpa da tela e da área de transferência.",
                        false,
                    );
                }
                sync_window(
                    &win,
                    &mut ctrl,
                    &mut view.borrow_mut(),
                    &mut modal_pass.borrow_mut(),
                );
            }
        })
    };

    // Format & revision controls inside the Gear Overlay Sheet
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_template_selected(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            win.set_stateless_template(idx);
            sync_window(
                &win,
                &mut ctrl.borrow_mut(),
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_revision_changed(move |_val| {
            let Some(win) = weak.upgrade() else { return };
            sync_window(
                &win,
                &mut ctrl.borrow_mut(),
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_revision_step_clicked(move |delta| {
            let Some(win) = weak.upgrade() else { return };
            let current = win
                .get_stateless_revision()
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            let next = if delta < 0 {
                current.saturating_sub(1)
            } else {
                current.saturating_add(1)
            };
            win.set_stateless_revision(next.to_string().into());
            sync_window(
                &win,
                &mut ctrl.borrow_mut(),
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }

    // Passphrase word input callbacks (Stage 1)
    {
        let pass = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_passphrase_edited(move |val| {
            let Some(win) = weak.upgrade() else { return };
            let mut raw = val.to_string();
            let mut ps = pass.borrow_mut();
            if let Some(remaining) = ps.handle_edited(&mut raw) {
                win.set_master_passphrase(remaining.as_str().into());
            }
            clear_sensitive_string(&mut raw);
            sync_passphrase_ui(&win, &ps);
        });
    }
    {
        let pass = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_passphrase_backspace_empty(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ps = pass.borrow_mut();
            if ps.handle_backspace_empty() {
                sync_passphrase_ui(&win, &ps);
            }
        });
    }
    {
        let pass = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_passphrase_escape_pressed(move || {
            let Some(win) = weak.upgrade() else { return };
            if win.get_passphrase_tips_open() || win.get_settings_open() {
                return;
            }
            let mut ps = pass.borrow_mut();
            if !ps.reveal_active {
                return;
            }
            let mut current = take_ui_passphrase(
                || win.get_master_passphrase(),
                || win.set_master_passphrase("".into()),
            );
            if let Some(updated) = ps.handle_reveal_toggled(false, &mut current) {
                win.set_master_passphrase(updated.as_str().into());
            }
            clear_sensitive_string(&mut current);
            sync_passphrase_ui(&win, &ps);
        });
    }
    {
        let pass = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_passphrase_reveal_toggled(move |active| {
            let Some(win) = weak.upgrade() else { return };
            let mut ps = pass.borrow_mut();
            if ps.word_mode {
                let mut current = take_ui_passphrase(
                    || win.get_master_passphrase(),
                    || win.set_master_passphrase("".into()),
                );
                if let Some(updated) = ps.handle_reveal_toggled(active, &mut current) {
                    win.set_master_passphrase(updated.as_str().into());
                }
                clear_sensitive_string(&mut current);
            } else {
                ps.reveal_active = active;
            }
            sync_passphrase_ui(&win, &ps);
        });
    }
    {
        let pass = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_passphrase_clear_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_master_passphrase("".into());
            let mut ps = pass.borrow_mut();
            ps.reset();
            set_feedback(&win, "", false);
            sync_passphrase_ui(&win, &ps);
        });
    }
    {
        let pass = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_passphrase_mode_toggle_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let had_field_text = !win.get_master_passphrase().is_empty();
            win.set_master_passphrase("".into());
            let mut ps = pass.borrow_mut();
            ps.handle_mode_toggle(had_field_text);
            set_feedback(&win, "", false);
            sync_passphrase_ui(&win, &ps);
        });
    }

    // Unlock (Stage 1 -> Stage 2)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass_state = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_unlock_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut current = take_ui_passphrase(
                || win.get_master_passphrase(),
                || win.set_master_passphrase("".into()),
            );
            let mut ps = pass_state.borrow_mut();
            let combined = ps.take_for_unlock(&mut current);
            clear_sensitive_string(&mut current);
            sync_passphrase_ui(&win, &ps);
            drop(ps);

            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            let mut mpass = modal_pass.borrow_mut();
            match combined {
                Ok(passphrase) => match ctrl.unlock_from_zeroizing(passphrase) {
                    Ok(()) => {
                        ctrl.set_mode(AppMode::Stateless);
                        win.set_settings_open(false);
                        win.set_passphrase_tips_open(false);
                        win.set_accounts_sheet_open(false);
                        win.set_stage2_picker_open(false);
                        win.set_tech_details_expanded(false);
                        win.set_advanced_details_expanded(false);
                        close_modal(&win, &mut view, &mut mpass);
                        set_feedback(&win, "", false);
                    }
                    Err(err) => set_feedback(&win, format_user_error(&err), true),
                },
                Err(PushWordError::LimitExceeded) => {
                    let err = DesktopError::Crypto(CryptoError::InvalidInput(
                        "master passphrase too long",
                    ));
                    set_feedback(&win, format_user_error(&err), true);
                }
                Err(_) => {
                    let err =
                        DesktopError::Crypto(CryptoError::InvalidInput("empty master passphrase"));
                    set_feedback(&win, format_user_error(&err), true);
                }
            }
            sync_window(&win, &mut ctrl, &mut view, &mut mpass);
        });
    }

    // Lock (back to pure Stage 1)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass_state = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_lock_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_master_passphrase("".into());
            win.set_settings_open(false);
            win.set_accounts_sheet_open(false);
            win.set_stage2_picker_open(false);
            let mut ps = pass_state.borrow_mut();
            ps.reset();
            sync_passphrase_ui(&win, &ps);
            drop(ps);

            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            let mut mpass = modal_pass.borrow_mut();
            close_modal(&win, &mut view, &mut mpass);
            ctrl.lock();
            set_feedback(&win, "", false);
            set_sheet_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view, &mut mpass);
        });
    }

    // Generate password (Stage 2 -> Stage 3)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_generate_stateless_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let rev = match parse_revision(win.get_stateless_revision().as_str()) {
                Ok(r) => r,
                Err(msg) => {
                    set_feedback(&win, msg, true);
                    return;
                }
            };
            let tpl = template_from_index(win.get_stateless_template());
            let service = win.get_stateless_service().to_string();
            let account = win.get_stateless_account().to_string();
            let req = StatelessRequest {
                service: service.clone(),
                account: account.clone(),
                revision: rev,
                template: tpl.as_str().to_owned(),
                protocol_version: CREDENTIAL_PROTOCOL_V1.to_owned(),
            };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            match ctrl.generate_stateless(&req) {
                Ok(_) => {
                    let tpl_idx = win.get_stateless_template();
                    view.context_label = format!("{} · {}", service.trim(), account.trim());
                    view.context_badge = if rev > 0 || tpl != TemplateId::StandardV1 {
                        format_settings_chip(tpl_idx, &rev.to_string())
                    } else {
                        String::new()
                    };
                    view.active_context = Some(ActiveCredentialContext {
                        service: service.trim().to_owned(),
                        account: account.trim().to_owned(),
                        revision: rev,
                        template_idx: tpl_idx,
                    });
                    view.just_copied = false;
                    win.set_stage2_picker_open(false);
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }

    // Back from Stage 3 (clears password from memory and returns to Stage 2)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_result_back_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            ctrl.clear_credential();
            view.just_copied = false;
            view.active_context = None;
            set_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }

    // Visibility / Copy / Clear clipboard now
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_toggle_credential_visibility(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let next = !ctrl.is_credential_visible();
            ctrl.set_credential_visible(next);
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_copy_credential_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            match ctrl.copy_current_credential() {
                Ok(()) => {
                    view.just_copied = true;
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_clear_clipboard_now_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            match ctrl.clear_clipboard_now() {
                Ok(()) => {
                    view.just_copied = false;
                    set_feedback(&win, "Área de transferência limpa.", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }

    // ---- Stage 2 account picker, autocomplete & list pills ----
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_context_edited(move || {
            let Some(win) = weak.upgrade() else { return };
            sync_window(
                &win,
                &mut ctrl.borrow_mut(),
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_toggle_picker_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let next = !win.get_stage2_picker_open();
            win.set_stage2_picker_open(next);
            sync_window(
                &win,
                &mut ctrl.borrow_mut(),
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_select_entry(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                return;
            };
            win.set_stateless_service(summary.key.service_id().into());
            win.set_stateless_account(summary.key.account_id().into());
            win.set_stateless_template(template_index_from_str(&summary.confirmed_template));
            win.set_stateless_revision(summary.confirmed_revision.to_string().into());
            win.set_stage2_picker_open(false);
            set_feedback(&win, "", false);
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_stage2_load_list_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_manifest_path().to_string();
            let word_mode = pass.borrow().word_mode;
            match handle_dialog_pick(&*dialog, DialogKind::OpenManifest, &current) {
                DialogOutcome::Selected(picked) => {
                    win.set_manifest_path(picked.into());
                    open_modal(
                        &win,
                        &mut view.borrow_mut(),
                        &mut modal_pass.borrow_mut(),
                        word_mode,
                        PendingModalAction::LoadList { after_note: None },
                        "Carregar lista",
                        String::new(),
                        "Abrir lista",
                        false,
                    );
                }
                DialogOutcome::Cancelled => {
                    // Stay calmly on Stage 2 when user dismisses the file picker.
                }
                DialogOutcome::Unavailable(notice) => {
                    open_modal(
                        &win,
                        &mut view.borrow_mut(),
                        &mut modal_pass.borrow_mut(),
                        word_mode,
                        PendingModalAction::LoadList { after_note: None },
                        "Carregar lista",
                        String::new(),
                        "Abrir lista",
                        false,
                    );
                    set_modal_feedback(&win, notice, true);
                }
            }
        });
    }
    {
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_create_list_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let word_mode = pass.borrow().word_mode;
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                word_mode,
                PendingModalAction::CreateList { initial_note: None },
                "Criar lista de contas",
                String::new(),
                "Criar lista",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_stage2_open_accounts_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let ctrl = ctrl.borrow();
            if ctrl.loaded_manifest().is_none() {
                return;
            }
            win.set_stage2_picker_open(false);
            win.set_add_section_expanded(ctrl.manifest_entries().is_empty());
            set_sheet_feedback(&win, "", false);
            win.set_accounts_sheet_open(true);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_derive_pending_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some((_, summary)) = find_matching_entry(
                &entries,
                win.get_stateless_service().as_str(),
                win.get_stateless_account().as_str(),
            ) else {
                return;
            };
            let pending_rev = summary
                .pending_revision
                .unwrap_or(summary.confirmed_revision);
            let pending_tpl_idx = summary
                .pending_template
                .as_deref()
                .map(template_index_from_str)
                .unwrap_or_else(|| template_index_from_str(&summary.confirmed_template));
            let svc = summary.key.service_id().to_owned();
            let acc = summary.key.account_id().to_owned();
            let key = summary.key.clone();
            match ctrl
                .pending_ready_for_entry(&key)
                .and_then(|ready| ctrl.derive_pending_for_ready(&ready).map(|_| ()))
            {
                Ok(()) => {
                    view.context_label = format!("{svc} · {acc}");
                    view.context_badge =
                        format!("Nova senha · {}", format_revision_human(pending_rev));
                    view.active_context = Some(ActiveCredentialContext {
                        service: svc,
                        account: acc,
                        revision: pending_rev,
                        template_idx: pending_tpl_idx,
                    });
                    view.just_copied = false;
                    win.set_stage2_picker_open(false);
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_request_confirm_rotation(move || {
            let Some(win) = weak.upgrade() else { return };
            let entries = ctrl.borrow().manifest_entries();
            let Some((_, summary)) = find_matching_entry(
                &entries,
                win.get_stateless_service().as_str(),
                win.get_stateless_account().as_str(),
            ) else {
                return;
            };
            let target = summary
                .pending_revision
                .map(format_revision_human)
                .unwrap_or_else(|| format_revision_human(summary.confirmed_revision));
            let desc = format!(
                "{} · {} — confirmar {} como ativa.",
                summary.key.service_id(),
                summary.key.account_id(),
                target
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::ConfirmRotation {
                    key: summary.key.clone(),
                    from_stage3: false,
                    from_stage2: true,
                },
                "Confirmar troca de senha",
                desc,
                "Confirmar troca",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage2_request_cancel_rotation(move || {
            let Some(win) = weak.upgrade() else { return };
            let entries = ctrl.borrow().manifest_entries();
            let Some((_, summary)) = find_matching_entry(
                &entries,
                win.get_stateless_service().as_str(),
                win.get_stateless_account().as_str(),
            ) else {
                return;
            };
            let desc = format!(
                "{} · {} — manter {} ativa.",
                summary.key.service_id(),
                summary.key.account_id(),
                format_revision_human(summary.confirmed_revision)
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::CancelRotation {
                    key: summary.key.clone(),
                    from_stage3: false,
                    from_stage2: true,
                },
                "Cancelar troca em andamento",
                desc,
                "Cancelar troca",
                false,
            );
        });
    }

    // ---- Stage 3 account list triggers ----
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage3_note_account_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let ctx = match view.borrow().active_context.clone() {
                Some(c) => c,
                None => return,
            };
            let word_mode = pass.borrow().word_mode;
            let tpl = template_from_index(ctx.template_idx);
            let ctx_summary = format!(
                "{} · {} ({} · {})",
                ctx.service,
                ctx.account,
                format_revision_human(ctx.revision),
                template_short_label(tpl)
            );
            if ctrl.borrow().loaded_manifest().is_none() {
                open_modal(
                    &win,
                    &mut view.borrow_mut(),
                    &mut modal_pass.borrow_mut(),
                    word_mode,
                    PendingModalAction::CreateList {
                        initial_note: Some(ctx),
                    },
                    "Criar lista de contas",
                    format!("Esta conta já será anotada: {ctx_summary}"),
                    "Criar lista e anotar",
                    true,
                );
                return;
            }
            let key = match EntryKey::new(&ctx.service, &ctx.account, CREDENTIAL_PROTOCOL_V1) {
                Ok(k) => k,
                Err(err) => {
                    set_feedback(&win, format_user_error(&err.into()), true);
                    return;
                }
            };
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                word_mode,
                PendingModalAction::AddEntry {
                    key,
                    revision: ctx.revision,
                    template: tpl,
                    from_sheet: false,
                },
                "Anotar conta na lista",
                ctx_summary,
                "Salvar na lista",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage3_request_start_rotation(move || {
            let Some(win) = weak.upgrade() else { return };
            let ctx = match view.borrow().active_context.clone() {
                Some(c) => c,
                None => return,
            };
            let entries = ctrl.borrow().manifest_entries();
            let Some((_, summary)) = find_matching_entry(&entries, &ctx.service, &ctx.account)
            else {
                return;
            };
            let next_rev = summary.confirmed_revision.saturating_add(1);
            let desc = format!(
                "{} · {} — gerar {}.",
                summary.key.service_id(),
                summary.key.account_id(),
                format_revision_human(next_rev)
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::StartRotation {
                    key: summary.key.clone(),
                },
                "Trocar senha",
                desc,
                "Gerar nova senha",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage3_request_confirm_rotation(move || {
            let Some(win) = weak.upgrade() else { return };
            let ctx = match view.borrow().active_context.clone() {
                Some(c) => c,
                None => return,
            };
            let entries = ctrl.borrow().manifest_entries();
            let Some((_, summary)) = find_matching_entry(&entries, &ctx.service, &ctx.account)
            else {
                return;
            };
            let target = summary
                .pending_revision
                .map(format_revision_human)
                .unwrap_or_else(|| format_revision_human(summary.confirmed_revision));
            let desc = format!(
                "{} · {} — confirmar {} como ativa.",
                summary.key.service_id(),
                summary.key.account_id(),
                target
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::ConfirmRotation {
                    key: summary.key.clone(),
                    from_stage3: true,
                    from_stage2: false,
                },
                "Confirmar troca de senha",
                desc,
                "Confirmar troca",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_stage3_request_cancel_rotation(move || {
            let Some(win) = weak.upgrade() else { return };
            let ctx = match view.borrow().active_context.clone() {
                Some(c) => c,
                None => return,
            };
            let entries = ctrl.borrow().manifest_entries();
            let Some((_, summary)) = find_matching_entry(&entries, &ctx.service, &ctx.account)
            else {
                return;
            };
            let desc = format!(
                "{} · {} — manter {} ativa.",
                summary.key.service_id(),
                summary.key.account_id(),
                format_revision_human(summary.confirmed_revision)
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::CancelRotation {
                    key: summary.key.clone(),
                    from_stage3: true,
                    from_stage2: false,
                },
                "Cancelar troca em andamento",
                desc,
                "Cancelar troca",
                false,
            );
        });
    }

    // ---- Loaded Account List Sheet callbacks ----
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_manifest_close_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.close_manifest();
            ctrl.set_mode(AppMode::Stateless);
            win.set_accounts_sheet_open(false);
            win.set_stage2_picker_open(false);
            set_feedback(&win, "Lista fechada.", false);
            set_sheet_feedback(&win, "", false);
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_add_revision_step_clicked(move |delta| {
            let Some(win) = weak.upgrade() else { return };
            let cur = win.get_add_revision_num().max(0);
            let next = if delta < 0 {
                cur.saturating_sub(1)
            } else {
                cur.saturating_add(1)
            };
            win.set_add_revision_num(next);
            sync_window(
                &win,
                &mut ctrl.borrow_mut(),
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_add_entry_requested(move || {
            let Some(win) = weak.upgrade() else { return };
            let rev = win.get_add_revision_num().max(0) as u64;
            let key = match EntryKey::new(
                win.get_add_service().as_str(),
                win.get_add_account().as_str(),
                CREDENTIAL_PROTOCOL_V1,
            ) {
                Ok(k) => k,
                Err(err) => {
                    set_sheet_feedback(&win, format_user_error(&err.into()), true);
                    return;
                }
            };
            let tpl = template_from_index(win.get_add_template());
            let desc = format!(
                "{} · {} ({} · {})",
                key.service_id(),
                key.account_id(),
                format_revision_human(rev),
                template_short_label(tpl)
            );
            set_sheet_feedback(&win, "", false);
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::AddEntry {
                    key,
                    revision: rev,
                    template: tpl,
                    from_sheet: true,
                },
                "Adicionar conta à lista",
                desc,
                "Salvar na lista",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_entry_derive_confirmed(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                return;
            };
            match ctrl.derive_confirmed_for_entry(&summary.key) {
                Ok(_) => {
                    let svc = summary.key.service_id().to_owned();
                    let acc = summary.key.account_id().to_owned();
                    let tpl_idx = template_index_from_str(&summary.confirmed_template);
                    view.context_label = format!("{svc} · {acc}");
                    view.context_badge = format_revision_human(summary.confirmed_revision);
                    view.active_context = Some(ActiveCredentialContext {
                        service: svc,
                        account: acc,
                        revision: summary.confirmed_revision,
                        template_idx: tpl_idx,
                    });
                    view.just_copied = false;
                    win.set_accounts_sheet_open(false);
                    set_feedback(&win, "", false);
                }
                Err(err) => set_sheet_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_entry_request_start_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let entries = ctrl.borrow().manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                return;
            };
            let next_rev = summary.confirmed_revision.saturating_add(1);
            let desc = format!(
                "{} · {} — gerar {}.",
                summary.key.service_id(),
                summary.key.account_id(),
                format_revision_human(next_rev)
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::StartRotation {
                    key: summary.key.clone(),
                },
                "Trocar senha",
                desc,
                "Gerar nova senha",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_entry_derive_pending(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                return;
            };
            match ctrl
                .pending_ready_for_entry(&summary.key)
                .and_then(|ready| ctrl.derive_pending_for_ready(&ready).map(|_| ()))
            {
                Ok(()) => {
                    let svc = summary.key.service_id().to_owned();
                    let acc = summary.key.account_id().to_owned();
                    let pending_rev = summary
                        .pending_revision
                        .unwrap_or(summary.confirmed_revision);
                    let pending_tpl_idx = summary
                        .pending_template
                        .as_deref()
                        .map(template_index_from_str)
                        .unwrap_or_else(|| template_index_from_str(&summary.confirmed_template));
                    view.context_label = format!("{svc} · {acc}");
                    view.context_badge = match summary.pending_revision {
                        Some(r) => format!("Nova senha · {}", format_revision_human(r)),
                        None => "Troca em andamento".to_owned(),
                    };
                    view.active_context = Some(ActiveCredentialContext {
                        service: svc,
                        account: acc,
                        revision: pending_rev,
                        template_idx: pending_tpl_idx,
                    });
                    view.just_copied = false;
                    win.set_accounts_sheet_open(false);
                    set_feedback(&win, "", false);
                }
                Err(err) => set_sheet_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view, &mut modal_pass.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_entry_request_confirm_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let entries = ctrl.borrow().manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                return;
            };
            let target = summary
                .pending_revision
                .map(format_revision_human)
                .unwrap_or_else(|| format_revision_human(summary.confirmed_revision));
            let desc = format!(
                "{} · {} — confirmar {} como ativa.",
                summary.key.service_id(),
                summary.key.account_id(),
                target
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::ConfirmRotation {
                    key: summary.key.clone(),
                    from_stage3: false,
                    from_stage2: false,
                },
                "Confirmar troca de senha",
                desc,
                "Confirmar troca",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_entry_request_cancel_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let entries = ctrl.borrow().manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                return;
            };
            let desc = format!(
                "{} · {} — manter {} ativa.",
                summary.key.service_id(),
                summary.key.account_id(),
                format_revision_human(summary.confirmed_revision)
            );
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::CancelRotation {
                    key: summary.key.clone(),
                    from_stage3: false,
                    from_stage2: false,
                },
                "Cancelar troca em andamento",
                desc,
                "Cancelar troca",
                false,
            );
        });
    }
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_browse_manifest_export_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_manifest_export_path().to_string();
            match handle_dialog_pick(&*dialog, DialogKind::ExportManifest, &current) {
                DialogOutcome::Selected(p) => {
                    win.set_manifest_export_path(p.into());
                    set_sheet_feedback(&win, "", false);
                }
                DialogOutcome::Cancelled => {}
                DialogOutcome::Unavailable(notice) => set_sheet_feedback(&win, notice, true),
            }
        });
    }
    {
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_manifest_export_requested(move || {
            let Some(win) = weak.upgrade() else { return };
            let dest_str = win.get_manifest_export_path().to_string();
            if dest_str.trim().is_empty() {
                set_sheet_feedback(&win, "Escolha o destino da cópia.", true);
                return;
            }
            let dest = ensure_manifest_extension(&dest_str);
            win.set_manifest_export_path(dest.to_string_lossy().as_ref().into());
            set_sheet_feedback(&win, "", false);
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::ExportBackup { dest },
                "Salvar cópia de segurança",
                "Grava uma nova cópia criptografada no destino escolhido.".to_owned(),
                "Salvar cópia",
                false,
            );
        });
    }
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_browse_conflict_compare_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_conflict_compare_path().to_string();
            match handle_dialog_pick(&*dialog, DialogKind::OpenManifest, &current) {
                DialogOutcome::Selected(p) => {
                    win.set_conflict_compare_path(p.into());
                    set_sheet_feedback(&win, "", false);
                }
                DialogOutcome::Cancelled => {}
                DialogOutcome::Unavailable(notice) => set_sheet_feedback(&win, notice, true),
            }
        });
    }
    {
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_conflict_compare_requested(move || {
            let Some(win) = weak.upgrade() else { return };
            let path_str = win.get_conflict_compare_path().to_string();
            if path_str.trim().is_empty() {
                set_sheet_feedback(&win, "Escolha a outra cópia para comparar.", true);
                return;
            }
            set_sheet_feedback(&win, "", false);
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::InspectConflict {
                    other_path: PathBuf::from(path_str.trim()),
                },
                "Comparar duas cópias",
                "Abre a outra cópia somente para leitura e mostra as diferenças.".to_owned(),
                "Comparar",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_dismiss_save_conflict_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.clear_last_conflict();
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_conflict_set_lineage(move |code| {
            let Some(win) = weak.upgrade() else { return };
            let choice = if code == 2 {
                LineageChoice::KeepRemote
            } else {
                LineageChoice::KeepLocal
            };
            let mut ctrl = ctrl.borrow_mut();
            if let Err(err) = ctrl.set_conflict_lineage(choice) {
                set_sheet_feedback(&win, format_user_error(&err), true);
            }
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_conflict_set_entry_decision(move |idx, choice_code, ack| {
            let Some(win) = weak.upgrade() else { return };
            let choice = match choice_code {
                1 => EntryResolution::KeepLocal,
                2 => EntryResolution::KeepRemote,
                3 => EntryResolution::Remove,
                _ => return,
            };
            let mut ctrl = ctrl.borrow_mut();
            let key = ctrl
                .conflict_session()
                .and_then(|s| s.diff().conflicts().get(idx as usize))
                .map(|c| c.key().clone());
            let Some(key) = key else { return };
            if let Err(err) = ctrl.set_conflict_decision(&key, choice, ack) {
                set_sheet_feedback(&win, format_user_error(&err), true);
            }
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }
    {
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_conflict_apply_requested(move || {
            let Some(win) = weak.upgrade() else { return };
            open_modal(
                &win,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
                pass.borrow().word_mode,
                PendingModalAction::ApplyConflictResolution,
                "Salvar escolhas na lista",
                "Aplica as decisões escolhidas e atualiza sua lista com segurança.".to_owned(),
                "Aplicar e salvar",
                false,
            );
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_conflict_cancel_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.cancel_conflict_resolution();
            set_sheet_feedback(&win, "Comparação cancelada.", false);
            sync_window(
                &win,
                &mut ctrl,
                &mut view.borrow_mut(),
                &mut modal_pass.borrow_mut(),
            );
        });
    }

    // ---- Unified On-Demand Modal callbacks ----
    {
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_switch_setup_mode(move |target_kind| {
            let Some(win) = weak.upgrade() else { return };
            let mut view = view.borrow_mut();
            let note_ctx = match view.pending_modal.clone() {
                Some(PendingModalAction::LoadList { after_note }) => after_note,
                Some(PendingModalAction::CreateList { initial_note }) => initial_note,
                _ => return,
            };
            let ctx_summary = note_ctx.as_ref().map(|ctx| {
                let tpl = template_from_index(ctx.template_idx);
                format!(
                    "{} · {} ({} · {})",
                    ctx.service,
                    ctx.account,
                    format_revision_human(ctx.revision),
                    template_short_label(tpl)
                )
            });
            let word_mode = modal_pass.borrow().word_mode;
            if target_kind == 1 {
                let summary = ctx_summary
                    .map(|s| format!("Depois de abrir a lista, vamos anotar: {s}"))
                    .unwrap_or_default();
                open_modal(
                    &win,
                    &mut view,
                    &mut modal_pass.borrow_mut(),
                    word_mode,
                    PendingModalAction::LoadList {
                        after_note: note_ctx,
                    },
                    "Carregar lista",
                    summary,
                    "Abrir lista",
                    true,
                );
            } else {
                let summary = ctx_summary
                    .map(|s| format!("Esta conta já será anotada: {s}"))
                    .unwrap_or_default();
                let btn = if note_ctx.is_some() {
                    "Criar lista e anotar"
                } else {
                    "Criar lista"
                };
                open_modal(
                    &win,
                    &mut view,
                    &mut modal_pass.borrow_mut(),
                    word_mode,
                    PendingModalAction::CreateList {
                        initial_note: note_ctx,
                    },
                    "Criar lista de contas",
                    summary,
                    btn,
                    true,
                );
            }
        });
    }
    {
        let weak = window.as_weak();
        window.on_modal_path_edited(move |val| {
            let Some(win) = weak.upgrade() else { return };
            win.set_modal_has_path(!val.trim().is_empty());
        });
    }
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_modal_browse_path_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let kind = if win.get_modal_action_kind() == 2 {
                DialogKind::CreateManifest
            } else {
                DialogKind::OpenManifest
            };
            let current = win.get_manifest_path().to_string();
            match handle_dialog_pick(&*dialog, kind, &current) {
                DialogOutcome::Selected(p) => {
                    win.set_manifest_path(p.into());
                    sync_modal_path_ui(&win);
                    set_modal_feedback(&win, "", false);
                }
                DialogOutcome::Cancelled => {}
                DialogOutcome::Unavailable(notice) => set_modal_feedback(&win, notice, true),
            }
        });
    }
    {
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_passphrase_edited(move |val| {
            let Some(win) = weak.upgrade() else { return };
            let mut raw = val.to_string();
            let mut ps = modal_pass.borrow_mut();
            if let Some(remaining) = ps.handle_edited(&mut raw) {
                win.set_modal_passphrase(remaining.as_str().into());
            }
            clear_sensitive_string(&mut raw);
            sync_modal_passphrase_ui(&win, &ps);
        });
    }
    {
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_passphrase_backspace_empty(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ps = modal_pass.borrow_mut();
            if ps.handle_backspace_empty() {
                sync_modal_passphrase_ui(&win, &ps);
            }
        });
    }
    {
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_passphrase_escape_pressed(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ps = modal_pass.borrow_mut();
            if !ps.reveal_active {
                return;
            }
            let mut current = take_ui_passphrase(
                || win.get_modal_passphrase(),
                || win.set_modal_passphrase("".into()),
            );
            if let Some(updated) = ps.handle_reveal_toggled(false, &mut current) {
                win.set_modal_passphrase(updated.as_str().into());
            }
            clear_sensitive_string(&mut current);
            sync_modal_passphrase_ui(&win, &ps);
        });
    }
    {
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_passphrase_reveal_toggled(move |active| {
            let Some(win) = weak.upgrade() else { return };
            let mut ps = modal_pass.borrow_mut();
            if ps.word_mode {
                let mut current = take_ui_passphrase(
                    || win.get_modal_passphrase(),
                    || win.set_modal_passphrase("".into()),
                );
                if let Some(updated) = ps.handle_reveal_toggled(active, &mut current) {
                    win.set_modal_passphrase(updated.as_str().into());
                }
                clear_sensitive_string(&mut current);
            } else {
                ps.reveal_active = active;
            }
            sync_modal_passphrase_ui(&win, &ps);
        });
    }
    {
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_passphrase_clear_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_modal_passphrase("".into());
            let mut ps = modal_pass.borrow_mut();
            ps.reset();
            set_modal_feedback(&win, "", false);
            sync_modal_passphrase_ui(&win, &ps);
        });
    }
    {
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_passphrase_mode_toggle_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let had_field_text = !win.get_modal_passphrase().is_empty();
            win.set_modal_passphrase("".into());
            let mut ps = modal_pass.borrow_mut();
            ps.handle_mode_toggle(had_field_text);
            set_modal_feedback(&win, "", false);
            sync_modal_passphrase_ui(&win, &ps);
        });
    }
    {
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_cancel_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            close_modal(&win, &mut view.borrow_mut(), &mut modal_pass.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let modal_pass = Rc::clone(&modal_pass_state);
        let weak = window.as_weak();
        window.on_modal_submit_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let action = match view.borrow().pending_modal.clone() {
                Some(a) => a,
                None => return,
            };

            // Validate path before consuming passphrase for load/create
            if matches!(
                action,
                PendingModalAction::LoadList { .. } | PendingModalAction::CreateList { .. }
            ) && win.get_manifest_path().trim().is_empty()
            {
                let msg = if matches!(action, PendingModalAction::LoadList { .. }) {
                    "Escolha o arquivo da lista."
                } else {
                    "Escolha onde salvar a nova lista."
                };
                set_modal_feedback(&win, msg, true);
                return;
            }

            let mut current = take_ui_passphrase(
                || win.get_modal_passphrase(),
                || win.set_modal_passphrase("".into()),
            );
            let mut mpass = modal_pass.borrow_mut();
            let word_mode = mpass.word_mode;
            let combined = mpass.take_for_unlock(&mut current);
            clear_sensitive_string(&mut current);
            sync_modal_passphrase_ui(&win, &mpass);

            let passphrase = match combined {
                Ok(p) => p,
                Err(PushWordError::LimitExceeded) => {
                    let err = DesktopError::Crypto(CryptoError::InvalidInput(
                        "master passphrase too long",
                    ));
                    set_modal_feedback(&win, format_user_error(&err), true);
                    return;
                }
                Err(_) => {
                    let err =
                        DesktopError::Crypto(CryptoError::InvalidInput("empty master passphrase"));
                    set_modal_feedback(&win, format_user_error(&err), true);
                    return;
                }
            };

            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();

            match action {
                PendingModalAction::LoadList { after_note } => {
                    let path = PathBuf::from(win.get_manifest_path().trim());
                    match ctrl.load_manifest_from_zeroizing(path.clone(), passphrase) {
                        Ok(_) => {
                            ctrl.set_mode(AppMode::ManagedRotation);
                            win.set_conflict_compare_path(path.to_string_lossy().as_ref().into());
                            if let Some(ctx) = after_note {
                                let entries = ctrl.manifest_entries();
                                if find_matching_entry(&entries, &ctx.service, &ctx.account)
                                    .is_some()
                                {
                                    close_modal(&win, &mut view, &mut mpass);
                                    set_feedback(
                                        &win,
                                        "Lista aberta — esta conta já está anotada.",
                                        false,
                                    );
                                } else if let Ok(key) = EntryKey::new(
                                    &ctx.service,
                                    &ctx.account,
                                    CREDENTIAL_PROTOCOL_V1,
                                ) {
                                    let tpl = template_from_index(ctx.template_idx);
                                    let desc = format!(
                                        "{} · {} ({} · {})",
                                        ctx.service,
                                        ctx.account,
                                        format_revision_human(ctx.revision),
                                        template_short_label(tpl)
                                    );
                                    open_modal(
                                        &win,
                                        &mut view,
                                        &mut mpass,
                                        word_mode,
                                        PendingModalAction::AddEntry {
                                            key,
                                            revision: ctx.revision,
                                            template: tpl,
                                            from_sheet: false,
                                        },
                                        "Anotar conta na lista",
                                        desc,
                                        "Salvar na lista",
                                        false,
                                    );
                                    set_modal_feedback(
                                        &win,
                                        "Lista aberta! Confirme sua frase mestre para anotar esta conta.",
                                        false,
                                    );
                                } else {
                                    close_modal(&win, &mut view, &mut mpass);
                                    set_feedback(&win, "Lista aberta.", false);
                                }
                            } else {
                                close_modal(&win, &mut view, &mut mpass);
                                set_feedback(&win, "Lista aberta.", false);
                            }
                        }
                        Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                    }
                }
                PendingModalAction::CreateList { initial_note } => {
                    let path = ensure_manifest_extension(&win.get_manifest_path());
                    win.set_manifest_path(path.to_string_lossy().as_ref().into());
                    sync_modal_path_ui(&win);
                    let create_result = match initial_note {
                        Some(ctx) => {
                            match EntryKey::new(&ctx.service, &ctx.account, CREDENTIAL_PROTOCOL_V1)
                            {
                                Ok(key) => {
                                    let tpl = template_from_index(ctx.template_idx);
                                    ctrl.create_manifest_with_entry_from_zeroizing(
                                        path.clone(),
                                        key,
                                        ctx.revision,
                                        tpl,
                                        passphrase,
                                    )
                                    .map(|_| "Lista criada e conta anotada.")
                                }
                                Err(err) => Err(err.into()),
                            }
                        }
                        None => ctrl
                            .create_manifest_from_zeroizing(path.clone(), passphrase)
                            .map(|_| "Nova lista criada."),
                    };
                    match create_result {
                        Ok(msg) => {
                            ctrl.set_mode(AppMode::ManagedRotation);
                            win.set_conflict_compare_path(path.to_string_lossy().as_ref().into());
                            close_modal(&win, &mut view, &mut mpass);
                            set_feedback(&win, msg, false);
                        }
                        Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                    }
                }
                PendingModalAction::AddEntry {
                    key,
                    revision,
                    template,
                    from_sheet,
                } => match ctrl.add_entry_and_save_from_zeroizing(key, revision, template, passphrase)
                {
                    Ok(()) => {
                        close_modal(&win, &mut view, &mut mpass);
                        if from_sheet {
                            win.set_add_service("".into());
                            win.set_add_account("".into());
                            win.set_add_revision_num(0);
                            win.set_add_section_expanded(false);
                            set_sheet_feedback(&win, "Conta adicionada.", false);
                        } else {
                            set_feedback(&win, "Conta anotada na sua lista.", false);
                        }
                    }
                    Err(DesktopError::SaveConflict(_)) => {
                        close_modal(&win, &mut view, &mut mpass);
                        win.set_accounts_sheet_open(true);
                        set_sheet_feedback(&win, "", false);
                    }
                    Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                },
                PendingModalAction::StartRotation { key } => {
                    let new_template = optional_rotation_template(win.get_modal_rotation_template());
                    match ctrl.start_rotation_from_zeroizing(&key, new_template, passphrase) {
                        Ok(ready) => {
                            close_modal(&win, &mut view, &mut mpass);
                            win.set_accounts_sheet_open(false);
                            let next_rev = ready.revision();
                            let next_tpl_idx = template_index_from_str(ready.template().as_str());
                            match ctrl.derive_pending_for_ready(&ready) {
                                Ok(_) => {
                                    view.context_label =
                                        format!("{} · {}", key.service_id(), key.account_id());
                                    view.context_badge = format!(
                                        "Nova senha · {}",
                                        format_revision_human(next_rev)
                                    );
                                    view.active_context = Some(ActiveCredentialContext {
                                        service: key.service_id().to_owned(),
                                        account: key.account_id().to_owned(),
                                        revision: next_rev,
                                        template_idx: next_tpl_idx,
                                    });
                                    view.just_copied = false;
                                    set_feedback(
                                        &win,
                                        "Atualize no site e depois clique em Confirmar troca.",
                                        false,
                                    );
                                }
                                Err(_) => set_feedback(
                                    &win,
                                    "Troca registrada. Abra a lista para gerar a nova senha.",
                                    false,
                                ),
                            }
                        }
                        Err(DesktopError::SaveConflict(_)) => {
                            close_modal(&win, &mut view, &mut mpass);
                            win.set_accounts_sheet_open(true);
                            set_sheet_feedback(&win, "", false);
                        }
                        Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                    }
                }
                PendingModalAction::ConfirmRotation {
                    key,
                    from_stage3,
                    from_stage2,
                } => match ctrl.confirm_rotation_from_zeroizing(&key, passphrase) {
                    Ok(rev) => {
                        close_modal(&win, &mut view, &mut mpass);
                        let msg = format!("Troca confirmada ({}).", format_revision_human(rev));
                        if from_stage2 || from_stage3 {
                            win.set_stateless_revision(rev.to_string().into());
                            if let Ok(recovery) = ctrl.entry_recovery_view(&key) {
                                let tpl_idx =
                                    template_index_from_str(recovery.confirmed().template().as_str());
                                win.set_stateless_template(tpl_idx);
                            }
                            if from_stage3 {
                                view.context_badge = format_revision_human(rev);
                            }
                            set_feedback(&win, msg, false);
                        } else {
                            set_sheet_feedback(&win, msg, false);
                        }
                    }
                    Err(DesktopError::SaveConflict(_)) => {
                        close_modal(&win, &mut view, &mut mpass);
                        win.set_accounts_sheet_open(true);
                        set_sheet_feedback(&win, "", false);
                    }
                    Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                },
                PendingModalAction::CancelRotation {
                    key,
                    from_stage3,
                    from_stage2,
                } => match ctrl.cancel_rotation_from_zeroizing(&key, passphrase) {
                    Ok(rev) => {
                        close_modal(&win, &mut view, &mut mpass);
                        let msg = format!("Troca cancelada ({} mantida).", format_revision_human(rev));
                        if from_stage2 || from_stage3 {
                            set_feedback(&win, msg, false);
                        } else {
                            set_sheet_feedback(&win, msg, false);
                        }
                    }
                    Err(DesktopError::SaveConflict(_)) => {
                        close_modal(&win, &mut view, &mut mpass);
                        win.set_accounts_sheet_open(true);
                        set_sheet_feedback(&win, "", false);
                    }
                    Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                },
                PendingModalAction::ExportBackup { dest } => {
                    match ctrl.export_manifest_from_zeroizing(&dest, passphrase) {
                        Ok(()) => {
                            close_modal(&win, &mut view, &mut mpass);
                            win.set_backup_section_expanded(false);
                            set_sheet_feedback(&win, "Cópia de segurança salva.", false);
                        }
                        Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                    }
                }
                PendingModalAction::InspectConflict { other_path } => {
                    match ctrl.inspect_conflict_from_zeroizing(other_path, passphrase) {
                        Ok(session) => {
                            let count = session.diff().conflicts().len();
                            let msg = if count == 0 {
                                "As duas cópias estão iguais.".to_owned()
                            } else if count == 1 {
                                "1 diferença encontrada.".to_owned()
                            } else {
                                format!("{count} diferenças encontradas.")
                            };
                            close_modal(&win, &mut view, &mut mpass);
                            win.set_compare_section_expanded(false);
                            set_sheet_feedback(&win, msg, false);
                        }
                        Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                    }
                }
                PendingModalAction::ApplyConflictResolution => {
                    match ctrl.apply_conflict_resolution_from_zeroizing(passphrase) {
                        Ok(_) => {
                            close_modal(&win, &mut view, &mut mpass);
                            set_sheet_feedback(&win, "Escolhas aplicadas e salvas.", false);
                        }
                        Err(DesktopError::SaveConflict(_)) => {
                            close_modal(&win, &mut view, &mut mpass);
                            set_sheet_feedback(&win, "", false);
                        }
                        Err(err) => set_modal_feedback(&win, format_user_error(&err), true),
                    }
                }
            }

            sync_window(&win, &mut ctrl, &mut view, &mut mpass);
        });
    }

    window.run()
}

#[cfg(test)]
mod design_system_check {
    slint::slint! {
        import { Theme } from "ui/theme.slint";
        import {
            ActionPill,
            ButtonVariant,
            BadgeTone,
            CardTone,
            IconKind,
            AppIcon,
            AppIconButton,
            AppButton,
            AppTextInput,
            AppCard,
            AppBadge,
            SettingOptionRow,
            SegmentedTabs,
            CollapsibleSection,
            AppCheckbox,
        } from "ui/components.slint";

        export component DesignSystemSmokeWindow inherits Window {
            background: Theme.bg-canvas;
            in-out property <string> sample-text: "";
            in-out property <int> active-tab: 0;
            in-out property <bool> section-open: false;
            in-out property <bool> confirmed: false;

            VerticalLayout {
                padding: Theme.space-4;
                spacing: Theme.space-3;
                alignment: start;

                HorizontalLayout {
                    spacing: Theme.space-2;
                    AppIcon { kind: IconKind.shield; }
                    AppIcon { kind: IconKind.info; }
                    AppIcon { kind: IconKind.help; }
                    AppIcon { kind: IconKind.folder; }
                    AppIconButton { icon: IconKind.settings; accessible-name: "Ajustes"; }
                }

                HorizontalLayout {
                    spacing: Theme.space-2;
                    ActionPill { text: "Padrão"; icon: IconKind.settings; }
                    ActionPill { text: "Carregar lista"; icon: IconKind.folder; }
                    ActionPill { text: "Criar lista"; icon: IconKind.plus; }
                    ActionPill { text: "2 contas"; icon: IconKind.list; highlighted: true; }
                }

                SegmentedTabs {
                    labels: ["Criar nova", "Carregar existente"];
                    active-index <=> root.active-tab;
                }

                AppBadge {
                    text: "Sessão expirada";
                    tone: BadgeTone.warning;
                }

                AppCard {
                    tone: CardTone.surface;

                    AppTextInput {
                        text <=> root.sample-text;
                        placeholder-text: "Digite algo";
                        is-password: true;
                        allow-reveal: true;
                    }

                    SettingOptionRow {
                        title: "Padrão";
                        subtitle: "Letras, números e símbolos";
                        selected: true;
                    }

                    HorizontalLayout {
                        spacing: Theme.space-2;
                        alignment: start;
                        AppButton { text: "Primário"; variant: ButtonVariant.primary; }
                        AppButton { text: "Secundário"; variant: ButtonVariant.secondary; }
                        AppButton { text: "Fantasma"; variant: ButtonVariant.ghost; }
                        AppButton { text: "Perigo"; variant: ButtonVariant.danger; }
                    }

                    CollapsibleSection {
                        title: "Mais opções";
                        subtitle: "Ajustes avançados";
                        expanded <=> root.section-open;

                        AppCheckbox {
                            label: "Confirmo esta ação";
                            checked <=> root.confirmed;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn design_system_components_compile_without_std_widgets() {
        let components_src = include_str!("../ui/components.slint");
        let theme_src = include_str!("../ui/theme.slint");
        let main_src = include_str!("../ui/main.slint");
        assert!(!components_src.contains("std-widgets.slint"));
        assert!(!theme_src.contains("std-widgets.slint"));
        assert!(!main_src.contains("std-widgets.slint"));
        let _smoke_type: fn() -> Result<DesignSystemSmokeWindow, slint::PlatformError> =
            DesignSystemSmokeWindow::new;
    }

    #[test]
    fn accounts_summary_chip_and_auto_clear_notice_are_human_portuguese() {
        assert_eq!(super::format_accounts_summary(0, 0), "Nenhuma conta ainda");
        assert_eq!(super::format_accounts_summary(1, 0), "1 conta");
        assert_eq!(
            super::format_accounts_summary(2, 1),
            "2 contas · 1 troca em andamento"
        );
        assert_eq!(
            super::format_accounts_summary(3, 2),
            "3 contas · 2 trocas em andamento"
        );
        assert_eq!(super::format_list_pill_label(0, 0, false), "Lista vazia");
        assert_eq!(super::format_list_pill_label(1, 0, false), "1 conta");
        assert_eq!(
            super::format_list_pill_label(2, 1, false),
            "2 contas · 1 troca"
        );
        assert_eq!(super::format_list_pill_label(2, 1, true), "Lista · atenção");
        assert_eq!(super::format_revision_human(0), "1ª senha");
        assert_eq!(super::format_revision_human(1), "2ª senha");
        assert_eq!(super::format_revision_human(2), "3ª senha");
        assert_eq!(
            super::format_revision_human(u64::MAX),
            "18446744073709551616ª senha"
        );
        assert_eq!(
            super::format_revision_settings_hint(""),
            "1ª senha · índice 0"
        );
        assert_eq!(
            super::format_revision_settings_hint("2"),
            "3ª senha · índice 2"
        );
        assert_eq!(super::format_settings_chip(0, ""), "Padrão");
        assert_eq!(super::format_settings_chip(0, "0"), "Padrão");
        assert_eq!(super::format_settings_chip(1, "0"), "Alfanumérico");
        assert_eq!(
            super::format_settings_chip(1, "2"),
            "Alfanumérico · 3ª senha"
        );
        assert_eq!(super::format_settings_chip(0, "1"), "Padrão · 2ª senha");
        assert_eq!(super::format_settings_chip(2, "0"), "PIN");
        assert_eq!(super::format_settings_chip(0, "abc"), "Padrão");

        use criptykey_core::{TemplateId, CREDENTIAL_PROTOCOL_V1};
        use criptykey_manifest::{EntryKey, ManifestEntry, PendingRotation, RotationState};
        let key = EntryKey::new("example.com", "user@example.com", CREDENTIAL_PROTOCOL_V1).unwrap();
        let entry_idle = ManifestEntry::new(
            [1u8; 16],
            key.clone(),
            0,
            TemplateId::StandardV1,
            RotationState::Idle,
        )
        .unwrap();
        assert_eq!(super::format_entry_state_human(None), "Ausente");
        assert_eq!(
            super::format_entry_state_human(Some(&entry_idle)),
            "1ª senha · Padrão"
        );
        let pending = PendingRotation::new(0, 1, TemplateId::AlphanumericV1).unwrap();
        let entry_pending = ManifestEntry::new(
            [1u8; 16],
            key,
            0,
            TemplateId::StandardV1,
            RotationState::Pending(pending),
        )
        .unwrap();
        assert_eq!(
            super::format_entry_state_human(Some(&entry_pending)),
            "1ª senha · Padrão → 2ª senha · Letras e números"
        );

        use crate::conflict_ui::EntrySummary;
        let summaries = vec![
            EntrySummary {
                key: EntryKey::new("example.com", "alice@example.com", CREDENTIAL_PROTOCOL_V1)
                    .unwrap(),
                confirmed_revision: 0,
                confirmed_template: "ck-template-standard-v1".to_owned(),
                pending_revision: None,
                pending_template: None,
            },
            EntrySummary {
                key: EntryKey::new("bank.example", "bob@example.com", CREDENTIAL_PROTOCOL_V1)
                    .unwrap(),
                confirmed_revision: 1,
                confirmed_template: "ck-template-numeric-v1".to_owned(),
                pending_revision: Some(2),
                pending_template: Some("ck-template-alphanumeric-v1".to_owned()),
            },
        ];
        assert_eq!(
            super::format_pending_banner(&summaries[1]),
            "Troca em andamento · indo para a 3ª senha"
        );
        assert_eq!(
            super::find_matching_entry(&summaries, "EXAMPLE.COM", "alice@example.com")
                .map(|(i, _)| i),
            Some(0)
        );
        assert!(super::find_matching_entry(&summaries, "other.com", "x@y.com").is_none());

        // Picker closed + empty fields => zero suggestions (uncluttered Stage 2)
        assert!(super::compute_stage2_suggestions(&summaries, "", "", false).is_empty());
        // Picker explicitly opened => lists all accounts
        assert_eq!(
            super::compute_stage2_suggestions(&summaries, "", "", true).len(),
            2
        );
        // Typing triggers autocomplete even with picker closed
        let bank_sugs = super::compute_stage2_suggestions(&summaries, "bank", "", false);
        assert_eq!(bank_sugs.len(), 1);
        assert!(bank_sugs[0].has_pending);
        assert_eq!(bank_sugs[0].revision_label.as_str(), "2ª senha");
        // Exact match hides autocomplete when picker is closed
        assert!(super::compute_stage2_suggestions(
            &summaries,
            "example.com",
            "alice@example.com",
            false
        )
        .is_empty());

        assert!(super::AUTO_CLEAR_NOTICE.contains("30 segundos"));
        assert!(super::AUTO_CLEAR_NOTICE.contains("mesmo que você copie outra coisa"));
        assert!(super::AUTO_CLEAR_NOTICE.contains("pode variar"));
        assert!(!super::AUTO_CLEAR_NOTICE.contains("best-effort"));
        assert!(!super::AUTO_CLEAR_NOTICE.contains("clipboard"));

        let main_src = include_str!("../ui/main.slint");
        assert!(!main_src.to_lowercase().contains("senha mestre"));
        assert!(main_src.contains("frase mestre"));
        assert!(main_src.contains("Como criar uma boa frase"));
        assert!(main_src.contains("Argon2id v1.3"));
        assert!(main_src.contains("HKDF-SHA-256"));
        assert!(main_src.contains("HMAC-SHA-256"));
        assert!(main_src.contains("XChaCha20-Poly1305"));
        assert!(main_src.contains("Detalhes avançados"));
    }
}

#[cfg(test)]
mod ux_guardrail {
    use std::io::ErrorKind;

    use criptykey_app::AppError;
    use criptykey_core::CryptoError;
    use criptykey_manifest::ManifestError;

    use crate::dialog::UNAVAILABLE_NOTICE;
    use crate::error::{format_user_error, DesktopError};
    use crate::tick::AUTO_CLEAR_NOTICE;

    /// Terms forbidden in Layer 1 user-facing copy (permitted only inside the
    /// collapsible Layer 2 "Sobre esta versão" / "Detalhes avançados" sheet).
    const FORBIDDEN_LAYER1_TERMS: &[&str] = &[
        "D-035",
        "D-040",
        "D-041",
        "D-042",
        "D-043",
        "D-044",
        "D-048",
        "P6-",
        "Zeroizing",
        "Vec<u8>",
        "SharedString",
        "Argon2id",
        "HKDF",
        "HMAC",
        "XChaCha20",
        "TLV",
        "SHA-256",
        "schema",
        "IME/SO",
        "service_id",
        "account_id",
        "entry_id",
        "manifest_id",
        "manifest_generation",
        "expected_gen",
        "local_gen",
        "ck-cred-v1",
        "ck-manifest-v1",
        "ck-template-",
        "Locked",
        "Unlocked",
        "Expired",
        "Stateless",
        "Managed Rotation",
        "best-effort",
        "last-write-wins",
        "senha mestre",
        "clipboard",
        "manifest",
        "PermissionDenied",
        "UTF-8",
        "Alfanum.",
    ];

    /// Extracts quoted string literals from Slint source, ignoring line comments.
    fn extract_slint_string_literals(source: &str) -> Vec<String> {
        let mut literals = Vec::new();
        for line in source.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let code = line.split("//").next().unwrap_or("");
            let mut chars = code.chars().peekable();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    let mut buf = String::new();
                    while let Some(inner) = chars.next() {
                        if inner == '\\' {
                            if let Some(escaped) = chars.next() {
                                buf.push(escaped);
                            }
                        } else if inner == '"' {
                            break;
                        } else {
                            buf.push(inner);
                        }
                    }
                    literals.push(buf);
                }
            }
        }
        literals
    }

    /// Detects standalone version prefixes like `v0`, `v1`, `v2` in Layer 1
    /// copy while allowing dotted technical versions such as `Argon2id v1.3`.
    fn has_forbidden_version_prefix(text: &str) -> bool {
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            if bytes[i] == b'v' || bytes[i] == b'V' {
                let prev_is_boundary = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'-');
                if !prev_is_boundary {
                    continue;
                }
                let mut j = i + 1;
                if j >= bytes.len() || !bytes[j].is_ascii_digit() {
                    continue;
                }
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'.') {
                    continue;
                }
                return true;
            }
        }
        false
    }

    fn assert_clean_layer1_copy(context: &str, text: &str) {
        let lower = text.to_lowercase();
        for term in FORBIDDEN_LAYER1_TERMS {
            assert!(
                !lower.contains(&term.to_lowercase()),
                "UX guardrail violation in {context}: forbidden term '{term}' found in {text:?}"
            );
        }
        assert!(
            !has_forbidden_version_prefix(text),
            "UX guardrail violation in {context}: standalone version prefix (e.g. v0/v1/v2) found in {text:?}"
        );
    }

    #[test]
    fn version_prefix_guardrail_distinguishes_human_vs_dotted() {
        assert!(has_forbidden_version_prefix("v0"));
        assert!(has_forbidden_version_prefix("Atual: v0 → Nova: v1"));
        assert!(has_forbidden_version_prefix("versão v2"));
        assert!(!has_forbidden_version_prefix("Argon2id v1.3"));
        assert!(!has_forbidden_version_prefix("Versão 1.1.0"));
        assert!(!has_forbidden_version_prefix("1ª senha · Padrão"));
        assert!(!has_forbidden_version_prefix(
            "Troca em andamento · indo para a 2ª senha"
        ));
        assert!(!has_forbidden_version_prefix("voce@exemplo.com"));
        assert!(!has_forbidden_version_prefix("rev1"));
    }

    #[test]
    fn slint_layer1_literals_contain_no_forbidden_jargon() {
        let main_src = include_str!("../ui/main.slint");
        let layer2_marker = "// Layer 2: Sobre esta versão";
        let (layer1_before, remainder) = main_src
            .split_once(layer2_marker)
            .expect("main.slint must keep the Layer 2 marker comment");
        let tips_marker = "// OVERLAY SHEET — DICAS DE FRASE MESTRE";
        let (_, after_layer2) = remainder
            .split_once(tips_marker)
            .expect("main.slint must keep the passphrase tips sheet marker");

        for lit in extract_slint_string_literals(layer1_before) {
            assert_clean_layer1_copy("main.slint (Layer 1)", &lit);
        }
        for lit in extract_slint_string_literals(after_layer2) {
            assert_clean_layer1_copy("main.slint (Sheets after Layer 2)", &lit);
        }

        let components_src = include_str!("../ui/components.slint");
        for lit in extract_slint_string_literals(components_src) {
            assert_clean_layer1_copy("components.slint", &lit);
        }
    }

    #[test]
    fn mandatory_security_notices_remain_present_in_layer1() {
        let main_src = include_str!("../ui/main.slint");
        assert!(main_src.contains("Versão 1.1.0"));
        assert!(!main_src.contains("Versão preliminar"));
        assert!(main_src.contains("100% offline"));
        assert!(main_src.contains("Nunca é salva neste aparelho."));
        assert!(main_src.contains("Limpar agora"));
        assert!(main_src.contains("Confirmo descartar a troca em andamento"));
        assert!(main_src.contains("Mesmo que você copie outra coisa nesse tempo."));
        assert!(main_src.contains("Por palavras"));
        assert!(main_src.contains("Texto livre"));
        assert!(main_src.contains("Carregar lista"));
        assert!(main_src.contains("Criar lista"));
        assert!(main_src.contains("Como funciona?"));
        assert!(main_src.contains("Nenhuma senha é salva"));
        assert!(main_src.contains("Tudo fica criptografado"));
        assert!(main_src.contains("Perder o arquivo não perde as senhas"));
        assert!(main_src.contains("Usada só nesta ação — nunca fica guardada na memória."));
        assert!(main_src.contains("Anotar esta conta"));
        assert!(main_src.contains("Mudou de senha? Anote na sua lista para não precisar decorar."));
        assert!(!main_src.to_lowercase().contains("não mostrar novamente"));

        let (_, modal_section) = main_src
            .split_once("// OVERLAY SHEET — CARREGAR / CRIAR LISTA & CONFIRMAR ALTERAÇÃO (D-043)")
            .expect("main.slint must keep the unified modal sheet marker");
        assert!(!modal_section.contains("AppCheckbox"));
        assert!(modal_section.contains("if root.modal-action-kind != 2 || root.modal-has-path"));
        assert!(modal_section.contains(
            "enabled: root.modal-action-kind != 2 || (root.modal-has-path && root.modal-has-passphrase);"
        ));

        assert!(AUTO_CLEAR_NOTICE.contains("30 segundos"));
        assert!(AUTO_CLEAR_NOTICE.contains("mesmo que você copie outra coisa"));
        assert!(AUTO_CLEAR_NOTICE.contains("pode variar"));
        assert_clean_layer1_copy("AUTO_CLEAR_NOTICE", AUTO_CLEAR_NOTICE);

        assert_clean_layer1_copy("SystemFileDialog::Unavailable", UNAVAILABLE_NOTICE);

        let passphrase_statuses = [
            super::STATUS_EXTRA_SPACE_IGNORED,
            super::STATUS_FREE_EXTRA_SPACE,
            super::STATUS_REVEALED_EXTRA_SPACE,
            super::STATUS_LIMIT_EXCEEDED,
            super::STATUS_LIMIT_REACHED,
            super::STATUS_REVEALED_LIMIT_REACHED,
            super::STATUS_LAST_WORD_REMOVED,
            super::STATUS_CLEARED_TO_WORD_MODE,
            super::STATUS_CLEARED_TO_FREE_MODE,
        ];
        for status in passphrase_statuses {
            assert_clean_layer1_copy("passphrase status", status);
        }
    }

    #[test]
    fn all_formatted_user_errors_are_human_portuguese_without_jargon() {
        let samples = vec![
            DesktopError::App(AppError::SessionLocked),
            DesktopError::App(AppError::SessionExpired),
            DesktopError::App(AppError::NoActiveCredential),
            DesktopError::App(AppError::ClipboardFailure("wl-copy exited with error")),
            DesktopError::Crypto(CryptoError::AuthenticationFailure),
            DesktopError::Crypto(CryptoError::UnsupportedProtocolVersion),
            DesktopError::Crypto(CryptoError::UnsupportedTemplate),
            DesktopError::Crypto(CryptoError::InvalidRevision),
            DesktopError::Crypto(CryptoError::KdfFailure),
            DesktopError::Crypto(CryptoError::DerivationFailure("counter overflow")),
            DesktopError::Crypto(CryptoError::InvalidManifest("truncated envelope")),
            DesktopError::Crypto(CryptoError::InvalidInput("empty master passphrase")),
            DesktopError::Crypto(CryptoError::InvalidInput("master passphrase too long")),
            DesktopError::Crypto(CryptoError::InvalidInput(
                "master passphrase is not valid utf-8",
            )),
            DesktopError::Crypto(CryptoError::InvalidInput("empty account identifier")),
            DesktopError::Crypto(CryptoError::InvalidInput("empty service identifier")),
            DesktopError::Crypto(CryptoError::InvalidInput(
                "service identifier must not contain spaces or url syntax",
            )),
            DesktopError::Crypto(CryptoError::InvalidInput("unknown internal error")),
            DesktopError::Manifest(ManifestError::UnsupportedSchemaVersion(99)),
            DesktopError::Manifest(ManifestError::InvalidFormat("bad tlv tag")),
            DesktopError::Manifest(ManifestError::LimitExceeded("max entries")),
            DesktopError::Manifest(ManifestError::DuplicateEntry),
            DesktopError::Manifest(ManifestError::DuplicateEntryId),
            DesktopError::Manifest(ManifestError::InvalidState("not pending")),
            DesktopError::Manifest(ManifestError::InvalidInput("manifest entry not found")),
            DesktopError::Manifest(ManifestError::InvalidInput("invalid manifest file path")),
            DesktopError::Manifest(ManifestError::Conflict("manifest file already exists")),
            DesktopError::Manifest(ManifestError::Conflict("diverged entries")),
            DesktopError::Manifest(ManifestError::UncertainPersistence("dir sync failed")),
            DesktopError::Manifest(ManifestError::Io {
                operation: "open",
                kind: ErrorKind::NotFound,
            }),
            DesktopError::Manifest(ManifestError::Io {
                operation: "open",
                kind: ErrorKind::PermissionDenied,
            }),
            DesktopError::Manifest(ManifestError::Io {
                operation: "create",
                kind: ErrorKind::AlreadyExists,
            }),
            DesktopError::Manifest(ManifestError::Io {
                operation: "write",
                kind: ErrorKind::InvalidData,
            }),
            DesktopError::Manifest(ManifestError::Io {
                operation: "sync",
                kind: ErrorKind::Other,
            }),
            DesktopError::NoManifestLoaded,
            DesktopError::NoManifestPath,
            DesktopError::InvalidInput("no active conflict session"),
            DesktopError::InvalidInput("lineage selection required when manifest_id differs"),
            DesktopError::InvalidInput("entry is not part of the active conflict diff"),
            DesktopError::InvalidInput(
                "cannot keep remote for entry present only in local manifest",
            ),
            DesktopError::InvalidInput(
                "cannot keep local for entry present only in remote manifest",
            ),
            DesktopError::InvalidInput("cannot remove a modified entry during conflict resolution"),
        ];

        for err in samples {
            let formatted = format_user_error(&err);
            assert!(
                !formatted.trim().is_empty(),
                "empty error message for {err:?}"
            );
            assert_clean_layer1_copy(&format!("format_user_error({err:?})"), &formatted);
        }
    }

    #[test]
    fn slint_accessibility_and_keyboard_invariants_hold() {
        let main_src = include_str!("../ui/main.slint");
        let components_src = include_str!("../ui/components.slint");

        // Every AppIconButton instantiation must provide an explicit accessible-name.
        for (source_name, src) in [
            ("main.slint", main_src),
            ("components.slint", components_src),
        ] {
            for (idx, _) in src.match_indices("AppIconButton {") {
                let tail = &src[idx..];
                let block = tail.split('}').next().unwrap_or(tail);
                assert!(
                    block.contains("accessible-name:"),
                    "{source_name}: AppIconButton missing accessible-name near offset {idx}"
                );
            }
        }

        // Escape closes overlays and Return/Space activates custom focusable controls.
        assert!(main_src.contains("Key.Escape"));
        assert!(components_src.contains("Key.Return || event.text == Key.Space"));
        assert!(components_src.contains("accessible-role: button;"));
        assert!(components_src.contains("accessible-role: checkbox;"));
        assert!(components_src.contains("accessible-expandable: true;"));

        assert!(main_src.contains("accessible-name: \"Versão da senha\""));
        assert!(main_src.contains("accessible-name: \"Aumentar versão inicial da senha\""));
        assert!(main_src.contains("accessible-name: \"Gerar senha de \" + entry.service"));
        assert!(main_src.contains(
            "accessible-name: \"Confirmo descartar a troca em andamento de \" + item.service"
        ));
    }
}

#[cfg(test)]
mod passphrase_ui_tests {
    use super::{
        free_text_has_extra_whitespace, inspect_revealed_word_mode, PassphraseInputState,
        STATUS_CLEARED_TO_FREE_MODE, STATUS_CLEARED_TO_WORD_MODE, STATUS_EXTRA_SPACE_IGNORED,
        STATUS_FREE_EXTRA_SPACE, STATUS_LAST_WORD_REMOVED, STATUS_LIMIT_EXCEEDED,
        STATUS_REVEALED_EXTRA_SPACE,
    };
    use crate::passphrase::PushWordError;
    use criptykey_core::canonical::MAX_PASSPHRASE_BYTES;

    #[test]
    fn word_mode_paste_extra_space_backspace_and_unlock_clear() {
        let mut st = PassphraseInputState::default();
        assert!(st.word_mode);
        assert!(!st.reveal_active);

        let mut typed = String::from("farol ");
        let rem = st.handle_edited(&mut typed).unwrap();
        assert!(typed.is_empty());
        assert!(rem.is_empty());
        assert_eq!(st.accumulator.word_count(), 1);
        assert_eq!(st.status_text, "");

        let mut extra = String::from(" ");
        let rem = st.handle_edited(&mut extra).unwrap();
        assert!(rem.is_empty());
        assert_eq!(st.status_text, STATUS_EXTRA_SPACE_IGNORED);
        assert_eq!(st.status_tone, 1);

        let mut pasted = String::from("janela  couve");
        let rem = st.handle_edited(&mut pasted).unwrap();
        assert_eq!(rem.as_str(), "couve");
        assert_eq!(st.accumulator.word_count(), 2);
        assert_eq!(st.status_text, STATUS_EXTRA_SPACE_IGNORED);

        assert!(st.handle_backspace_empty());
        assert_eq!(st.accumulator.word_count(), 1);
        assert_eq!(st.status_text, STATUS_LAST_WORD_REMOVED);

        let mut cur = String::from("nuvem");
        let taken = st.take_for_unlock(&mut cur).unwrap();
        assert_eq!(taken.as_slice(), b"farol nuvem");
        assert!(cur.is_empty());
        assert!(st.accumulator.is_empty());
        assert!(!st.reveal_active);
        assert_eq!(st.status_text, "");
    }

    #[test]
    fn reveal_roundtrip_and_unlock_while_revealed_never_duplicates_words() {
        let mut st = PassphraseInputState::default();
        let mut pasted = String::from("um dois ");
        let _ = st.handle_edited(&mut pasted);
        assert_eq!(st.accumulator.word_count(), 2);

        let mut current = String::new();
        let revealed = st.handle_reveal_toggled(true, &mut current).unwrap();
        assert_eq!(revealed.as_str(), "um dois ");
        assert_eq!(st.status_text, "");

        let mut to_unlock = revealed.as_str().to_owned();
        let out = st.take_for_unlock(&mut to_unlock).unwrap();
        assert_eq!(out.as_slice(), b"um dois");
        assert!(to_unlock.is_empty());
        assert!(st.accumulator.is_empty());
        assert!(!st.reveal_active);
    }

    #[test]
    fn revealed_word_mode_detects_extra_spaces_and_limit() {
        assert_eq!(inspect_revealed_word_mode("um dois "), (false, false));
        assert_eq!(inspect_revealed_word_mode(" um dois"), (true, false));
        assert_eq!(inspect_revealed_word_mode("um  dois"), (true, false));
        assert_eq!(inspect_revealed_word_mode("um\tdois"), (true, false));
        let exact = "a".repeat(MAX_PASSPHRASE_BYTES);
        assert_eq!(inspect_revealed_word_mode(&exact), (false, false));
        let over = "a".repeat(MAX_PASSPHRASE_BYTES + 1);
        assert_eq!(inspect_revealed_word_mode(&over), (false, true));

        let mut st = PassphraseInputState::default();
        let mut empty = String::new();
        let _ = st.handle_reveal_toggled(true, &mut empty);
        let mut edited = String::from("alfa  beta");
        assert!(st.handle_edited(&mut edited).is_none());
        assert_eq!(st.status_text, STATUS_REVEALED_EXTRA_SPACE);

        let mut closing = String::from("alfa  beta");
        let rem = st.handle_reveal_toggled(false, &mut closing).unwrap();
        assert_eq!(rem.as_str(), "beta");
        assert_eq!(st.accumulator.word_count(), 1);
        assert_eq!(st.status_text, STATUS_EXTRA_SPACE_IGNORED);
    }

    #[test]
    fn free_text_preserves_spaces_warns_non_blockingly_and_mode_toggle_clears() {
        assert!(!free_text_has_extra_whitespace("farol janela couve"));
        assert!(free_text_has_extra_whitespace(" farol"));
        assert!(free_text_has_extra_whitespace("farol "));
        assert!(free_text_has_extra_whitespace("farol  janela"));
        assert!(free_text_has_extra_whitespace("farol\tjanela"));

        let mut st = PassphraseInputState::default();
        let mut word = String::from("segredo ");
        let _ = st.handle_edited(&mut word);
        assert_eq!(st.accumulator.word_count(), 1);

        st.handle_mode_toggle(false);
        assert!(!st.word_mode);
        assert!(st.accumulator.is_empty());
        assert_eq!(st.status_text, STATUS_CLEARED_TO_FREE_MODE);
        assert_eq!(st.status_tone, 1);

        let mut free_raw = String::from("  duplo  ");
        assert!(st.handle_edited(&mut free_raw).is_none());
        assert!(free_raw.is_empty());
        assert_eq!(st.status_text, STATUS_FREE_EXTRA_SPACE);

        let mut free_unlock = String::from("  duplo  ");
        let taken = st.take_for_unlock(&mut free_unlock).unwrap();
        assert_eq!(taken.as_slice(), b"  duplo  ");
        assert!(free_unlock.is_empty());

        st.handle_mode_toggle(true);
        assert!(st.word_mode);
        assert_eq!(st.status_text, STATUS_CLEARED_TO_WORD_MODE);
    }

    #[test]
    fn unlock_limit_exceeded_clears_state_and_sets_warning() {
        let mut st = PassphraseInputState::default();
        let big = "x".repeat(MAX_PASSPHRASE_BYTES);
        st.accumulator.push_word(&big).unwrap();

        let mut extra = String::from("y");
        let res = st.take_for_unlock(&mut extra);
        assert_eq!(res, Err(PushWordError::LimitExceeded));
        assert!(extra.is_empty());
        assert!(st.accumulator.is_empty());
        assert!(!st.reveal_active);

        let mut over_paste = format!("{} y ", "z".repeat(MAX_PASSPHRASE_BYTES));
        let _ = st.handle_edited(&mut over_paste);
        assert_eq!(st.status_text, STATUS_LIMIT_EXCEEDED);
    }

    #[test]
    fn modal_passphrase_has_value_tracks_word_reveal_and_free_modes() {
        let mut st = PassphraseInputState::default();
        assert!(!super::modal_passphrase_has_value(&st, ""));
        assert!(!super::modal_passphrase_has_value(&st, "   "));
        assert!(super::modal_passphrase_has_value(&st, "alfa"));

        let mut typed = String::from("alfa ");
        let _ = st.handle_edited(&mut typed);
        assert!(super::modal_passphrase_has_value(&st, ""));

        let mut cur = String::new();
        let revealed = st.handle_reveal_toggled(true, &mut cur).unwrap();
        assert!(super::modal_passphrase_has_value(&st, revealed.as_str()));
        // Clearing revealed text disables submit even before leaving reveal mode.
        assert!(!super::modal_passphrase_has_value(&st, "   "));

        st.handle_mode_toggle(false);
        assert!(!super::modal_passphrase_has_value(&st, ""));
        assert!(super::modal_passphrase_has_value(&st, " "));
    }
}
