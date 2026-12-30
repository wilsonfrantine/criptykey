//! Slint UI wiring connecting [`MainWindow`] to [`DesktopController`], the
//! mandatory 1-second [`TickTimer`] (`D-035`), and the optional
//! [`FileDialogPort`] (`D-047`).

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use criptykey_app::{SessionStatus, StatelessRequest};
use criptykey_core::{TemplateId, CREDENTIAL_PROTOCOL_V1, MANIFEST_PROTOCOL_V1};
use criptykey_manifest::{
    EntryDiffKind, EntryKey, EntryResolution, LineageChoice, ManifestEntry, RotationState,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::conflict_ui::{short_sha256_hex, ConflictSession};
use crate::controller::{AppMode, DefaultDesktopController};
use crate::dialog::{DialogKind, DialogOutcome, FileDialogPort, SystemFileDialog};
use crate::error::format_user_error;
use crate::passphrase::clear_sensitive_string;
use crate::tick::{TickTimer, AUTO_CLEAR_NOTICE};

slint::slint! {
    export { MainWindow, ManifestEntryItem, ConflictEntryItem } from "ui/main.slint";
    export { Theme } from "ui/theme.slint";
    export { ButtonVariant, BadgeTone, CardTone } from "ui/components.slint";
}

const MASKED_PLACEHOLDER: &str = "••••••••••••••••••••";
const EMPTY_PLACEHOLDER: &str = "Sua senha aparecerá aqui quando você clicar em Gerar senha";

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
        None => "Não existe nesta cópia".to_owned(),
        Some(e) => {
            let tpl = template_label_from_id(e.confirmed_template());
            match e.rotation_state() {
                RotationState::Idle => {
                    format!("Versão {} · {tpl}", e.confirmed_revision())
                }
                RotationState::Pending(p) => {
                    let ptpl = template_label_from_id(p.pending_template());
                    format!(
                        "Versão {} · {tpl} (troca em andamento para versão {} · {ptpl})",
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
        return "Nenhuma conta salva ainda".to_owned();
    }
    let accounts_part = if total == 1 {
        "1 conta salva".to_owned()
    } else {
        format!("{total} contas salvas")
    };
    if pending == 0 {
        accounts_part
    } else if pending == 1 {
        format!("{accounts_part} · 1 troca em andamento")
    } else {
        format!("{accounts_part} · {pending} trocas em andamento")
    }
}

fn sync_window(window: &MainWindow, ctrl: &mut DefaultDesktopController) {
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

    match ctrl.clipboard_clear_alert() {
        Some(_) => {
            window.set_clipboard_clear_alert(
                "A senha copiada pode continuar acessível. Clique em \"Limpar agora\" para tentar de novo.".into(),
            );
        }
        None => {
            window.set_clipboard_clear_alert("".into());
        }
    }

    let visible = ctrl.is_credential_visible();
    match ctrl.current_credential() {
        Ok(Some(cred)) => {
            window.set_has_credential(true);
            window.set_credential_visible(visible);
            if visible {
                window.set_credential_display(cred.as_str().into());
            } else {
                window.set_credential_display(MASKED_PLACEHOLDER.into());
            }
        }
        Ok(None) | Err(_) => {
            window.set_has_credential(false);
            window.set_credential_visible(false);
            window.set_credential_display(EMPTY_PLACEHOLDER.into());
        }
    }

    // ---- Minhas contas summary & entry list ----
    match ctrl.loaded_manifest() {
        Some(loaded) => {
            window.set_has_manifest_loaded(true);
            let entries = ctrl.manifest_entries();
            let pending_count = ctrl.pending_entry_count();
            window.set_manifest_summary(
                format_accounts_summary(entries.len(), pending_count).into(),
            );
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

    // ---- Save conflict banner (humanized Layer 1 + technical Layer 2) ----
    let mut tech_conflict_parts = Vec::new();
    match ctrl.last_conflict() {
        Some(report) => {
            window.set_has_save_conflict(true);
            window.set_save_conflict_summary(
                "Esta lista foi alterada antes de salvarmos. Nenhuma alteração foi sobrescrita. Compare as duas cópias abaixo para escolher o que manter.".into(),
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
                "1 conta igual".to_owned()
            } else {
                format!("{unchanged} contas iguais")
            };
            let diff_label = if conflict_count == 1 {
                "1 diferença encontrada".to_owned()
            } else {
                format!("{conflict_count} diferenças encontradas")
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
                        EntryDiffKind::OnlyInLocal => (0, "Só nesta lista", String::new()),
                        EntryDiffKind::OnlyInRemote => (1, "Só na outra cópia", String::new()),
                        EntryDiffKind::Modified(fields) => {
                            let mut parts = Vec::new();
                            if fields.confirmed_revision_differs {
                                parts.push("versão atual");
                            }
                            if fields.confirmed_template_differs {
                                parts.push("formato atual");
                            }
                            if fields.pending_state_differs {
                                parts.push("troca em andamento");
                            }
                            if fields.entry_id_differs {
                                parts.push("identificador interno");
                            }
                            (2, "Diferente nas duas", parts.join(", "))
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
    let selected_tpl = if ctrl.mode() == AppMode::ManagedRotation {
        template_from_index(window.get_add_template())
    } else {
        template_from_index(window.get_stateless_template())
    };
    window.set_tech_protocol_info(
        format!(
            "Protocolos preliminares (DRAFT): {CREDENTIAL_PROTOCOL_V1} (derivação determinística) · {MANIFEST_PROTOCOL_V1} (lista cifrada). Referências: D-035, D-040–D-044, D-048."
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
        "Nota de memória: a senha mestre é convertida imediatamente para Zeroizing<Vec<u8>> e o campo da UI é limpo após o uso. Buffers de IME/SO e da camada gráfica permanecem best-effort."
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
    let dialog: Rc<dyn FileDialogPort> = Rc::new(SystemFileDialog::new());

    window.set_auto_clear_notice(AUTO_CLEAR_NOTICE.into());
    sync_window(&window, &mut controller.borrow_mut());

    // Mandatory 1-second periodic tick timer (D-035).
    let _tick_timer = {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        TickTimer::start(move || {
            let mut ctrl = ctrl.borrow_mut();
            ctrl.tick();
            if let Some(win) = weak.upgrade() {
                sync_window(&win, &mut ctrl);
            }
        })
    };

    // Mode switching
    {
        let ctrl = Rc::clone(&controller);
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
            sync_window(&win, &mut ctrl);
        });
    }

    // Unlock
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_unlock_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_master_passphrase(),
                || win.set_master_passphrase("".into()),
            );
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.unlock_from_buffer(&mut pass) {
                Ok(()) => set_feedback(&win, "Sessão desbloqueada. Pronto para gerar senhas.", false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }

    // Lock
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_lock_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_master_passphrase("".into());
            win.set_manifest_passphrase("".into());
            let mut ctrl = ctrl.borrow_mut();
            ctrl.lock();
            set_feedback(&win, "Sessão bloqueada e senha limpa da memória.", false);
            sync_window(&win, &mut ctrl);
        });
    }

    // Generate password (default mode)
    {
        let ctrl = Rc::clone(&controller);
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
            let req = StatelessRequest {
                service: win.get_stateless_service().to_string(),
                account: win.get_stateless_account().to_string(),
                revision: rev,
                template: template_from_index(win.get_stateless_template())
                    .as_str()
                    .to_owned(),
                protocol_version: CREDENTIAL_PROTOCOL_V1.to_owned(),
            };
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.generate_stateless(&req) {
                Ok(_) => set_feedback(
                    &win,
                    "Senha pronta e oculta. Use \"Mostrar\" ou \"Copiar senha\" abaixo.",
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl);
        });
    }

    // Visibility / Copy / Clear password / Clear area now
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_toggle_credential_visibility(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let next = !ctrl.is_credential_visible();
            ctrl.set_credential_visible(next);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_copy_credential_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.copy_current_credential() {
                Ok(()) => set_feedback(
                    &win,
                    "Senha copiada. A área de transferência será limpa automaticamente em 30 segundos.",
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_clear_credential_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.clear_credential();
            set_feedback(&win, "Senha limpa da memória.", false);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_clear_clipboard_now_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.clear_clipboard_now() {
                Ok(()) => set_feedback(&win, "Área de transferência limpa.", false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl);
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
                set_feedback(&win, "Escolha ou informe o arquivo da lista de contas.", true);
                return;
            }
            let path = PathBuf::from(path_str.trim());
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.load_manifest_from_buffer(path.clone(), &mut pass) {
                Ok(_) => {
                    win.set_conflict_compare_path(path.to_string_lossy().as_ref().into());
                    set_feedback(&win, "Lista de contas aberta.", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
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
                set_feedback(&win, "Escolha onde criar a nova lista de contas.", true);
                return;
            }
            let path = PathBuf::from(path_str.trim());
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.create_manifest_from_buffer(path.clone(), &mut pass) {
                Ok(_) => {
                    win.set_conflict_compare_path(path.to_string_lossy().as_ref().into());
                    set_feedback(&win, "Nova lista de contas criada.", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_manifest_close_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_manifest_passphrase("".into());
            let mut ctrl = ctrl.borrow_mut();
            ctrl.close_manifest();
            set_feedback(&win, "Lista fechada da memória. O arquivo continua salvo.", false);
            sync_window(&win, &mut ctrl);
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
                set_feedback(&win, "Escolha o destino para salvar a cópia de segurança.", true);
                return;
            }
            let dest = PathBuf::from(dest_str.trim());
            let ctrl = ctrl.borrow();
            match ctrl.export_manifest_from_buffer(&dest, &mut pass) {
                Ok(()) => set_feedback(&win, "Cópia de segurança salva com sucesso.", false),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
        });
    }

    // ---- Add account & per-account password rotation actions ----
    {
        let ctrl = Rc::clone(&controller);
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
                    set_feedback(&win, "Conta adicionada e salva na lista.", false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_entry_derive_confirmed(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else { return };
            match ctrl.derive_confirmed_for_entry(&summary.key) {
                Ok(_) => set_feedback(
                    &win,
                    "Senha atual pronta e oculta. Use \"Mostrar\" ou \"Copiar senha\" abaixo.",
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_entry_start_rotation(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let new_template = optional_rotation_template(win.get_rotation_new_template());
            let mut ctrl = ctrl.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else {
                clear_sensitive_string(&mut pass);
                return;
            };
            match ctrl.start_rotation_from_buffer(&summary.key, new_template, &mut pass) {
                Ok(ready) => {
                    // Pending rotation is now durably persisted (D-040).
                    match ctrl.derive_pending_for_ready(&ready) {
                        Ok(_) => set_feedback(
                            &win,
                            "A nova senha já foi registrada como em andamento. Depois de atualizar no site, clique em Confirmar troca — ou em Cancelar troca para manter a anterior.",
                            false,
                        ),
                        Err(_) => set_feedback(
                            &win,
                            "Troca registrada com segurança. Desbloqueie a sessão acima e clique em \"Gerar nova senha\" para vê-la.",
                            false,
                        ),
                    }
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_entry_derive_pending(move |idx| {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            let entries = ctrl.manifest_entries();
            let Some(summary) = entries.get(idx as usize) else { return };
            match ctrl
                .pending_ready_for_entry(&summary.key)
                .and_then(|ready| ctrl.derive_pending_for_ready(&ready).map(|_| ()))
            {
                Ok(()) => set_feedback(
                    &win,
                    "Nova senha pronta e oculta. Use \"Mostrar\" ou \"Copiar senha\" abaixo.",
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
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
                Ok(rev) => set_feedback(
                    &win,
                    format!("Troca confirmada e salva. Agora a versão ativa é {rev}."),
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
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
                Ok(rev) => set_feedback(
                    &win,
                    format!("Troca cancelada. A versão {rev} continua ativa."),
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }

    // ---- Compare two copies and resolve differences explicitly ----
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_dismiss_save_conflict_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.clear_last_conflict();
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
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
                set_feedback(&win, "Escolha ou informe a outra cópia para comparar.", true);
                return;
            }
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.inspect_conflict_from_buffer(PathBuf::from(path_str.trim()), &mut pass) {
                Ok(session) => {
                    let count = session.diff().conflicts().len();
                    let msg = if count == 0 {
                        "As duas cópias estão iguais. Nenhuma escolha é necessária.".to_owned()
                    } else if count == 1 {
                        "Comparação concluída: 1 diferença encontrada. Escolha o que manter."
                            .to_owned()
                    } else {
                        format!(
                            "Comparação concluída: {count} diferenças encontradas. Escolha o que manter em cada uma."
                        )
                    };
                    set_feedback(&win, msg, false);
                }
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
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
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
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
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_conflict_apply_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut pass = take_ui_passphrase(
                || win.get_manifest_passphrase(),
                || win.set_manifest_passphrase("".into()),
            );
            let mut ctrl = ctrl.borrow_mut();
            match ctrl.apply_conflict_resolution_from_buffer(&mut pass) {
                Ok(_) => set_feedback(
                    &win,
                    "Suas escolhas foram aplicadas e a lista foi salva com segurança.",
                    false,
                ),
                Err(err) => set_feedback(&win, format_user_error(&err), true),
            }
            clear_sensitive_string(&mut pass);
            sync_window(&win, &mut ctrl);
        });
    }
    {
        let ctrl = Rc::clone(&controller);
        let weak = window.as_weak();
        window.on_conflict_cancel_clicked(move || {
            let Some(win) = weak.upgrade() else { return };
            let mut ctrl = ctrl.borrow_mut();
            ctrl.cancel_conflict_resolution();
            set_feedback(
                &win,
                "Comparação cancelada. Os arquivos originais continuam intactos.",
                false,
            );
            sync_window(&win, &mut ctrl);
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
            AppButton,
            AppTextInput,
            AppCard,
            AppBadge,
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
    fn accounts_summary_and_auto_clear_notice_are_human_portuguese() {
        assert_eq!(super::format_accounts_summary(0, 0), "Nenhuma conta salva ainda");
        assert_eq!(super::format_accounts_summary(1, 0), "1 conta salva");
        assert_eq!(
            super::format_accounts_summary(2, 1),
            "2 contas salvas · 1 troca em andamento"
        );
        assert_eq!(
            super::format_accounts_summary(3, 2),
            "3 contas salvas · 2 trocas em andamento"
        );
        assert!(super::AUTO_CLEAR_NOTICE.contains("30 segundos"));
        assert!(super::AUTO_CLEAR_NOTICE.contains("mesmo que você copie outra coisa"));
        assert!(super::AUTO_CLEAR_NOTICE.contains("pode variar"));
        assert!(!super::AUTO_CLEAR_NOTICE.contains("best-effort"));
        assert!(!super::AUTO_CLEAR_NOTICE.contains("clipboard"));
    }
}
