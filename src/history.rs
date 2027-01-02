use std::path::PathBuf;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib, glib::clone};

use crate::{constants::packet_log_path, window::Window};

const MAX_HISTORY_ENTRIES: usize = 50;

#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub direction: String,
    pub peer_name: String,
    pub summary: String,
    pub total_bytes: u64,
    pub medium: String,
    pub path: Option<String>,
    pub text: Option<String>,
}

fn history_path() -> PathBuf {
    packet_log_path()
        .parent()
        .map(|p| p.join("history.tsv"))
        .unwrap_or_else(|| PathBuf::from("history.tsv"))
}

fn escape_field(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn unescape_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn now_timestamp() -> String {
    glib::DateTime::now_local()
        .ok()
        .and_then(|dt| dt.format("%m-%d %H:%M").ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "Now".into())
}

pub fn load_history() -> Vec<HistoryEntry> {
    let Ok(content) = fs_err::read_to_string(history_path()) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let timestamp = unescape_field(parts.next()?);
            let direction = unescape_field(parts.next()?);
            let peer_name = unescape_field(parts.next()?);
            let summary = unescape_field(parts.next()?);
            let total_bytes = parts.next()?.parse::<u64>().ok()?;
            let medium = unescape_field(parts.next()?);
            let path = parts
                .next()
                .map(unescape_field)
                .filter(|s| !s.is_empty());
            let text = parts
                .next()
                .map(unescape_field)
                .filter(|s| !s.is_empty());
            Some(HistoryEntry {
                timestamp,
                direction,
                peer_name,
                summary,
                total_bytes,
                medium,
                path,
                text,
            })
        })
        .collect()
}

pub fn record_history(entry: HistoryEntry) {
    let mut entries = load_history();
    entries.insert(0, entry);
    entries.truncate(MAX_HISTORY_ENTRIES);
    let path = history_path();
    if let Some(parent) = path.parent() {
        let _ = fs_err::create_dir_all(parent);
    }
    let body = entries
        .iter()
        .map(|e| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                escape_field(&e.timestamp),
                escape_field(&e.direction),
                escape_field(&e.peer_name),
                escape_field(&e.summary),
                e.total_bytes,
                escape_field(&e.medium),
                escape_field(e.path.as_deref().unwrap_or("")),
                escape_field(e.text.as_deref().unwrap_or("")),
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let _ = fs_err::write(path, body);
}

pub fn clear_history() {
    let _ = fs_err::remove_file(history_path());
}

pub fn present_history_dialog(win: &Window) {
    let dialog = adw::Dialog::builder()
        .title(&gettext("Transfer History"))
        .content_width(460)
        .content_height(520)
        .build();

    let toolbar_view = adw::ToolbarView::builder()
        .top_bar_style(adw::ToolbarStyle::Flat)
        .build();
    let header = adw::HeaderBar::new();
    let clear_btn = gtk::Button::builder()
        .label(&gettext("Clear"))
        .css_classes(["flat"])
        .build();
    header.pack_end(&clear_btn);
    toolbar_view.add_top_bar(&header);

    let stack = gtk::Stack::new();
    let empty_page = adw::StatusPage::builder()
        .icon_name("document-open-recent-symbolic")
        .title(&gettext("No Recent Transfers"))
        .description(&gettext("Completed sends and receives will appear here"))
        .build();
    stack.add_named(&empty_page, Some("empty"));

    let scrolled = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .build();
    let clamp = adw::Clamp::builder()
        .maximum_size(440)
        .margin_top(12)
        .margin_bottom(18)
        .margin_start(16)
        .margin_end(16)
        .build();
    let group = adw::PreferencesGroup::new();
    clamp.set_child(Some(&group));
    scrolled.set_child(Some(&clamp));
    stack.add_named(&scrolled, Some("list"));

    let entries = load_history();
    if entries.is_empty() {
        clear_btn.set_visible(false);
        stack.set_visible_child_name("empty");
    } else {
        stack.set_visible_child_name("list");
        for entry in entries {
            let icon_name = if entry.direction == "sent" {
                "mail-send-symbolic"
            } else {
                "folder-download-symbolic"
            };
            let size_part = if entry.total_bytes > 0 {
                format!(" · {}", human_bytes::human_bytes(entry.total_bytes as f64))
            } else {
                String::new()
            };
            let subtitle = format!(
                "{}{} · {} · {}",
                entry.peer_name, size_part, entry.medium, entry.timestamp
            );
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&entry.summary))
                .subtitle(glib::markup_escape_text(&subtitle))
                .build();
            row.add_prefix(&gtk::Image::from_icon_name(icon_name));

            if let Some(text) = entry.text {
                let copy_btn = gtk::Button::builder()
                    .icon_name("edit-copy-symbolic")
                    .valign(gtk::Align::Center)
                    .css_classes(["flat", "circular"])
                    .tooltip_text(&gettext("Copy text"))
                    .build();
                copy_btn.connect_clicked(clone!(
                    #[weak]
                    win,
                    move |_| {
                        win.clipboard().set_text(&text);
                        crate::utils::toast::add_toast(
                            win.upcast_ref(),
                            adw::Toast::new(&gettext("Copied to clipboard")),
                        );
                    }
                ));
                row.add_suffix(&copy_btn);
            } else if let Some(path) = entry.path {
                let open_btn = gtk::Button::builder()
                    .icon_name("folder-open-symbolic")
                    .valign(gtk::Align::Center)
                    .css_classes(["flat", "circular"])
                    .tooltip_text(&gettext("Show in folder"))
                    .build();
                open_btn.connect_clicked(clone!(
                    #[weak]
                    win,
                    move |_| {
                        let file = gio::File::for_path(&path);
                        let launcher = gtk::FileLauncher::new(Some(&file));
                        launcher.open_containing_folder(Some(&win), gio::Cancellable::NONE, |_| {});
                    }
                ));
                row.add_suffix(&open_btn);
            }
            group.add(&row);
        }
    }

    clear_btn.connect_clicked(clone!(
        #[weak]
        stack,
        #[weak]
        clear_btn,
        move |_| {
            clear_history();
            clear_btn.set_visible(false);
            stack.set_visible_child_name("empty");
        }
    ));

    toolbar_view.set_content(Some(&stack));
    dialog.set_child(Some(&toolbar_view));
    dialog.present(Some(win));
}
