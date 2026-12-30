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

use crate::conflict_ui::{short_sha256_hex, ConflictSession};
use crate::controller::{AppMode, DefaultDesktopController};
use crate::dialog::{DialogKind, DialogOutcome, FileDialogPort, SystemFileDialog};
use crate::error::{format_user_error, DesktopError};
use crate::passphrase::{
    clear_sensitive_string, take_passphrase_buffer, PassphraseAccumulator, PushWordError,
};
use crate::tick::{TickTimer, AUTO_CLEAR_NOTICE};

slint::slint! {
    export { MainWindow, ManifestEntryItem, ConflictEntryItem } from "ui/main.slint";
    export { Theme } from "ui/theme.slint";
    export { ButtonVariant, BadgeTone, CardTone, IconKind } from "ui/components.slint";
}

const MASKED_PLACEHOLDER: &str = "••••••••••••";

#[derive(Default)]
struct UiViewState {
    context_label: String,
    context_badge: String,
    just_copied: bool,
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

fn format_settings_chip(template_idx: i32, raw_rev: &str) -> String {
    let tpl = template_short_label(template_from_index(template_idx));
    let rev = raw_rev.trim();
    let rev_display = if rev.is_empty() { "0" } else { rev };
    format!("{tpl} · v{rev_display}")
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
            match e.rotation_state() {
                RotationState::Idle => format!("v{} · {tpl}", e.confirmed_revision()),
                RotationState::Pending(p) => {
                    let ptpl = template_label_from_id(p.pending_template());
                    format!(
                        "v{} · {tpl} → v{} · {ptpl}",
                        e.confirmed_revision(),
                        p.pending_revision()
                    )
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

fn sync_window(window: &MainWindow, ctrl: &mut DefaultDesktopController, view: &mut UiViewState) {
    window.set_active_mode(match ctrl.mode() {
        AppMode::Stateless => 0,
        AppMode::ManagedRotation => 1,
    });

    let (status_code, status_label) = match ctrl.status() {
        SessionStatus::Locked => (0, "Bloqueado"),
        SessionStatus::Unlocked => (1, "Desbloqueado"),
        SessionStatus::Expired => (2, "Expirado"),
    };
    window.set_session_status_code(status_code);
    window.set_session_status(status_label.into());

    // Clear visual context when session is no longer unlocked
    if status_code != 1 {
        view.just_copied = false;
        view.context_label.clear();
        view.context_badge.clear();
    }

    window.set_settings_chip_label(
        format_settings_chip(
            window.get_stateless_template(),
            window.get_stateless_revision().as_str(),
        )
        .into(),
    );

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
            window.set_has_credential(false);
            window.set_credential_visible(false);
            window.set_credential_display("".into());
            window.set_credential_just_copied(false);
        }
    }

    // ---- Minhas contas summary & entry list ----
    match ctrl.loaded_manifest() {
        Some(loaded) => {
            window.set_has_manifest_loaded(true);
            let entries = ctrl.manifest_entries();
            let pending_count = ctrl.pending_entry_count();
            window
                .set_manifest_summary(format_accounts_summary(entries.len(), pending_count).into());
            let items: Vec<ManifestEntryItem> = entries
                .into_iter()
                .enumerate()
                .map(|(i, e)| ManifestEntryItem {
                    index: i as i32,
                    service: e.key.service_id().into(),
                    account: e.key.account_id().into(),
                    confirmed_revision: e.confirmed_revision.to_string().into(),
                    confirmed_template_label: template_label_from_str(&e.confirmed_template).into(),
                    has_pending: e.pending_revision.is_some(),
                    pending_revision: e
                        .pending_revision
                        .map(|r| r.to_string())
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
            window.set_manifest_summary("".into());
            window.set_manifest_entries(ModelRc::new(VecModel::from(Vec::new())));
            window.set_tech_manifest_info("".into());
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
        "Nota de memória: no modo Por palavras, o acumulador pré-aloca Zeroizing<Vec<u8>> (1024 bytes) e o campo é limpo ao desbloquear, bloquear, alternar modo ou expirar. Ao revelar a frase completa, o texto passa temporariamente por SharedString/TextInput; buffers da UI, IME e SO permanecem best-effort."
            .into(),
    );
}

fn set_feedback(window: &MainWindow, msg: impl Into<SharedString>, is_error: bool) {
    window.set_feedback_message(msg.into());
    window.set_feedback_is_error(is_error);
}

fn handle_dialog_pick(
    window: &MainWindow,
    dialog: &dyn FileDialogPort,
    kind: DialogKind,
    current: &str,
    on_selected: impl FnOnce(String),
) {
    let suggested = if current.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(current.trim()))
    };
    match dialog.pick_path(kind, suggested.as_deref()) {
        DialogOutcome::Selected(path) => {
            on_selected(path.to_string_lossy().into_owned());
            set_feedback(window, "", false);
        }
        DialogOutcome::Cancelled => {}
        DialogOutcome::Unavailable(notice) => {
            set_feedback(window, notice, true);
        }
    }
}

/// Runs the Slint desktop application loop with the real 1-second `tick()`
/// timer (`D-035`) and `SystemFileDialog` (`D-047`).
pub fn run_desktop() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;
    let controller = Rc::new(RefCell::new(DefaultDesktopController::new_native()));
    let view_state = Rc::new(RefCell::new(UiViewState::default()));
    let pass_state = Rc::new(RefCell::new(PassphraseInputState::default()));
    let dialog: Rc<dyn FileDialogPort> = Rc::new(SystemFileDialog::new());

    window.set_auto_clear_notice(AUTO_CLEAR_NOTICE.into());
    sync_passphrase_ui(&window, &pass_state.borrow());
    sync_window(
        &window,
        &mut controller.borrow_mut(),
        &mut view_state.borrow_mut(),
    );

    // Mandatory 1-second periodic tick timer (D-035).
    let _tick_timer = {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass = Rc::clone(&pass_state);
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
                sync_window(&win, &mut ctrl, &mut view.borrow_mut());
            }
        })
    };

    // Mode switching (unlocked only)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_mode_changed(move |mode_idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.set_mode(if mode_idx == 1 {
                AppMode::ManagedRotation
            } else {
                AppMode::Stateless
            });
            set_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }

    // Format & revision controls inside the Gear Overlay Sheet
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_template_selected(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            win.set_stateless_template(idx);
            sync_window(&win, &mut ctrl.borrow_mut(), &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_revision_changed(move |val| {
            let Some(win) = weak.upgrade() else { return };
            let _ = val;
            sync_window(&win, &mut ctrl.borrow_mut(), &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
            sync_window(&win, &mut ctrl.borrow_mut(), &mut view.borrow_mut());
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
            match combined {
                Ok(passphrase) => match ctrl.unlock_from_zeroizing(passphrase) {
                    Ok(()) => {
                        ctrl.set_mode(AppMode::Stateless);
                        win.set_settings_open(false);
                        win.set_passphrase_tips_open(false);
                        win.set_tech_details_expanded(false);
                        win.set_advanced_details_expanded(false);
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
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }

    // Lock (back to pure Stage 1)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let pass_state = Rc::clone(&pass_state);
        let weak = window.as_weak();
        window.on_lock_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_master_passphrase("".into());
            win.set_manifest_passphrase("".into());
            win.set_settings_open(false);
            let mut ps = pass_state.borrow_mut();
            ps.reset();
            sync_passphrase_ui(&win, &ps);
            drop(ps);
            let mut ctrl = ctrl.borrow_mut();
            ctrl.lock();
            set_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }

    // Generate password (Stage 2 -> Stage 3)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
                    view.context_label = format!("{} · {}", service.trim(), account.trim());
                    view.context_badge = if rev > 0 || tpl != TemplateId::StandardV1 {
                        format!("{} · v{rev}", template_short_label(tpl))
                    } else {
                        String::new()
                    };
                    view.just_copied = false;
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view);
        });
    }

    // Back from Stage 3 (clears password from memory and returns to origin view)
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_result_back_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            ctrl.clear_credential();
            view.just_copied = false;
            set_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view);
        });
    }

    // Visibility / Copy / Clear password / Clear area now
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_toggle_credential_visibility(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let next = !ctrl.is_credential_visible();
            ctrl.set_credential_visible(next);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
            sync_window(&win, &mut ctrl, &mut view);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_clear_credential_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            ctrl.clear_credential();
            view.just_copied = false;
            set_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
            sync_window(&win, &mut ctrl, &mut view);
        });
    }

    // ---- Optional native file dialogs (D-047) ----
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_browse_manifest_open_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_manifest_path().to_string();
            handle_dialog_pick(&win, &*dialog, DialogKind::OpenManifest, &current, |p| {
                win.set_manifest_path(p.into());
            });
        });
    }
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_browse_manifest_create_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_manifest_path().to_string();
            handle_dialog_pick(&win, &*dialog, DialogKind::CreateManifest, &current, |p| {
                win.set_manifest_path(p.into());
            });
        });
    }
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_browse_manifest_export_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_manifest_export_path().to_string();
            handle_dialog_pick(&win, &*dialog, DialogKind::ExportManifest, &current, |p| {
                win.set_manifest_export_path(p.into());
            });
        });
    }
    {
        let dialog = Rc::clone(&dialog);
        let weak = window.as_weak();
        window.on_browse_conflict_compare_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let current = win.get_conflict_compare_path().to_string();
            handle_dialog_pick(&win, &*dialog, DialogKind::OpenManifest, &current, |p| {
                win.set_conflict_compare_path(p.into());
            });
        });
    }

    // ---- Account list load / create / close / backup ----
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_manifest_load_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let path_str = win.get_manifest_path().to_string();
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            if path_str.trim().is_empty() {
                clear_sensitive_string(&mut pass);
                set_feedback(&win, "Escolha o arquivo da lista.", true);
                return;
            }
            let path = PathBuf::from(path_str.trim());
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.load_manifest_from_buffer(path.clone(), &mut pass) {
                Ok(_) => {
                    win.set_conflict_compare_path(path.to_string_lossy().as_ref().into());
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_manifest_create_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let path_str = win.get_manifest_path().to_string();
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            if path_str.trim().is_empty() {
                clear_sensitive_string(&mut pass);
                set_feedback(&win, "Escolha onde criar a nova lista.", true);
                return;
            }
            let path = PathBuf::from(path_str.trim());
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.create_manifest_from_buffer(path.clone(), &mut pass) {
                Ok(_) => {
                    win.set_conflict_compare_path(path.to_string_lossy().as_ref().into());
                    set_feedback(&win, "Nova lista criada.", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_manifest_close_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_manifest_passphrase("".into());
            let mut ctrl = ctrl.borrow_mut();
            ctrl.close_manifest();
            set_feedback(&win, "", false);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_manifest_export_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let dest_str = win.get_manifest_export_path().to_string();
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            if dest_str.trim().is_empty() {
                clear_sensitive_string(&mut pass);
                set_feedback(&win, "Escolha o destino da cópia.", true);
                return;
            }
            let dest = PathBuf::from(dest_str.trim());
            let ctrl = ctrl.borrow();
            match ctrl.export_manifest_from_buffer(&dest, &mut pass) {
                Ok(()) => set_feedback(&win, "Cópia de segurança salva.", false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
        });
    }

    // ---- Add account & rotation actions (deriving transitions to Stage 3!) ----
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_add_entry_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let rev = match parse_revision(win.get_add_revision().as_str()) {
                Ok(r) => r,
                Err(msg) => {
                    clear_sensitive_string(&mut pass);
                    set_feedback(&win, msg, true);
                    return;
                }
            };
            let key = match EntryKey::new(
                win.get_add_service().as_str(),
                win.get_add_account().as_str(),
                CREDENTIAL_PROTOCOL_V1,
            ) {
                Ok(k) => k,
                Err(err) => {
                    clear_sensitive_string(&mut pass);
                    set_feedback(&win, format_user_error(&err.into()), true);
                    return;
                }
            };
            let template = template_from_index(win.get_add_template());
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.add_entry_and_save_from_buffer(key, rev, template, &mut pass) {
                Ok(()) => {
                    win.set_add_service("".into());
                    win.set_add_account("".into());
                    win.set_add_revision("0".into());
                    win.set_add_section_expanded(false);
                    set_feedback(&win, "Conta adicionada.", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
                    view.context_label = format!(
                        "{} · {}",
                        summary.key.service_id(),
                        summary.key.account_id()
                    );
                    view.context_badge = format!("v{}", summary.confirmed_revision);
                    view.just_copied = false;
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_entry_start_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let new_template = optional_rotation_template(win.get_rotation_new_template());
            let mut ctrl = ctrl.borrow_mut();
            let mut view = view.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                clear_sensitive_string(&mut pass);
                return;
            };
            match ctrl.start_rotation_from_buffer(&summary.key, new_template, &mut pass) {
                Ok(ready) => {
                    // Pending rotation is durably persisted before deriving (D-040).
                    match ctrl.derive_pending_for_ready(&ready) {
                        Ok(_) => {
                            view.context_label = format!(
                                "{} · {}",
                                summary.key.service_id(),
                                summary.key.account_id()
                            );
                            view.context_badge = "Troca em andamento".to_owned();
                            view.just_copied = false;
                            set_feedback(
                                &win,
                                "Atualize no site e depois clique em Confirmar troca na lista.",
                                false,
                            );
                        }
                        Err(_) => set_feedback(
                            &win,
                            "Troca registrada. Toque em \"Ver nova\" para abrir a senha.",
                            false,
                        ),
                    }
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
                    view.context_label = format!(
                        "{} · {}",
                        summary.key.service_id(),
                        summary.key.account_id()
                    );
                    view.context_badge = match summary.pending_revision {
                        Some(r) => format!("Nova senha · v{r}"),
                        None => "Troca em andamento".to_owned(),
                    };
                    view.just_copied = false;
                    set_feedback(&win, "", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl, &mut view);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_entry_confirm_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let mut ctrl = ctrl.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                clear_sensitive_string(&mut pass);
                return;
            };
            match ctrl.confirm_rotation_from_buffer(&summary.key, &mut pass) {
                Ok(rev) => set_feedback(&win, format!("Troca confirmada (v{rev})."), false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_entry_cancel_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let mut ctrl = ctrl.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                clear_sensitive_string(&mut pass);
                return;
            };
            match ctrl.cancel_rotation_from_buffer(&summary.key, &mut pass) {
                Ok(rev) => set_feedback(&win, format!("Troca cancelada (v{rev} mantida)."), false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }

    // ---- Compare two copies and resolve differences explicitly ----
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_dismiss_save_conflict_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.clear_last_conflict();
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_conflict_compare_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let path_str = win.get_conflict_compare_path().to_string();
            if path_str.trim().is_empty() {
                clear_sensitive_string(&mut pass);
                set_feedback(&win, "Escolha a outra cópia para comparar.", true);
                return;
            }
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.inspect_conflict_from_buffer(PathBuf::from(path_str.trim()), &mut pass) {
                Ok(session) => {
                    let count = session.diff().conflicts().len();
                    let msg = if count == 0 {
                        "As duas cópias estão iguais.".to_owned()
                    } else if count == 1 {
                        "1 diferença encontrada.".to_owned()
                    } else {
                        format!("{count} diferenças encontradas.")
                    };
                    set_feedback(&win, msg, false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
                set_feedback(&win, format_user_error(&err), true);
            }
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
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
                set_feedback(&win, format_user_error(&err), true);
            }
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_conflict_apply_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.apply_conflict_resolution_from_buffer(&mut pass) {
                Ok(_) => set_feedback(&win, "Escolhas aplicadas e salvas.", false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let view = Rc::clone(&view_state);
        let weak = window.as_weak();
        window.on_conflict_cancel_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.cancel_conflict_resolution();
            set_feedback(&win, "Comparação cancelada.", false);
            sync_window(&win, &mut ctrl, &mut view.borrow_mut());
        });
    }

    window.run()
}

#[cfg(test)]
mod design_system_check {
    slint::slint! {
        import { Theme } from "ui/theme.slint";
        import {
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
                    AppIconButton { icon: IconKind.settings; accessible-name: "Ajustes"; }
                }

                SegmentedTabs {
                    labels: ["Gerar senha", "Minhas contas"];
                    active-index <=> root.active-tab;
                }

                AppBadge {
                    text: "Versão preliminar";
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
        assert_eq!(super::format_settings_chip(0, ""), "Padrão · v0");
        assert_eq!(super::format_settings_chip(1, "2"), "Alfanumérico · v2");
        assert_eq!(super::format_settings_chip(2, "0"), "PIN · v0");
        assert!(super::AUTO_CLEAR_NOTICE.contains("30 segundos"));
        assert!(super::AUTO_CLEAR_NOTICE.contains("mesmo que você copie outra coisa"));
        assert!(super::AUTO_CLEAR_NOTICE.contains("pode variar"));
        assert!(!super::AUTO_CLEAR_NOTICE.contains("best-effort"));
        assert!(!super::AUTO_CLEAR_NOTICE.contains("clipboard"));

        // Verify updated UI wording invariants
        let main_src = include_str!("../ui/main.slint");
        assert!(!main_src.to_lowercase().contains("senha mestre"));
        assert!(main_src.contains("frase mestre"));
        assert!(main_src.contains("Voltar para gerar senhas"));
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

    fn assert_clean_layer1_copy(context: &str, text: &str) {
        let lower = text.to_lowercase();
        for term in FORBIDDEN_LAYER1_TERMS {
            assert!(
                !lower.contains(&term.to_lowercase()),
                "UX guardrail violation in {context}: forbidden term '{term}' found in {text:?}"
            );
        }
    }

    #[test]
    fn slint_layer1_literals_contain_no_forbidden_jargon() {
        let main_src = include_str!("../ui/main.slint");
        let layer2_marker = "// Layer 2: Sobre esta versão";
        let (layer1_before, remainder) = main_src
            .split_once(layer2_marker)
            .expect("main.slint must keep the Layer 2 marker comment");
        let tips_marker = "// OVERLAY SHEET — DICAS DE FRASE MESTRE";
        let (_, tips_section) = remainder
            .split_once(tips_marker)
            .expect("main.slint must keep the passphrase tips sheet marker");

        for lit in extract_slint_string_literals(layer1_before) {
            assert_clean_layer1_copy("main.slint (Layer 1)", &lit);
        }
        for lit in extract_slint_string_literals(tips_section) {
            assert_clean_layer1_copy("main.slint (Dicas de frase mestre)", &lit);
        }

        let components_src = include_str!("../ui/components.slint");
        for lit in extract_slint_string_literals(components_src) {
            assert_clean_layer1_copy("components.slint", &lit);
        }
    }

    #[test]
    fn mandatory_security_notices_remain_present_in_layer1() {
        let main_src = include_str!("../ui/main.slint");
        assert!(main_src.contains("Versão 1.0.0"));
        assert!(!main_src.contains("Versão preliminar"));
        assert!(main_src.contains("100% offline"));
        assert!(main_src.contains("Nunca é salva neste aparelho."));
        assert!(main_src.contains("Limpar agora"));
        assert!(main_src.contains("Confirmo descartar a troca em andamento"));
        assert!(main_src.contains("Mesmo que você copie outra coisa nesse tempo."));
        assert!(main_src.contains("Por palavras"));
        assert!(main_src.contains("Texto livre"));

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

        // Numeric revision input in Accounts list must have explicit accessible-name.
        assert!(main_src.contains("accessible-name: \"Versão inicial da senha\""));
        assert!(main_src.contains("accessible-name: \"Versão da senha\""));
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

        // Opening reveal exports trailing single space without spurious warning.
        let mut current = String::new();
        let revealed = st.handle_reveal_toggled(true, &mut current).unwrap();
        assert_eq!(revealed.as_str(), "um dois ");
        assert_eq!(st.status_text, "");

        // Unlocking directly while reveal is open must not duplicate words.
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
}
