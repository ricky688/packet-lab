use crate::{
    ext::MessageExt,
    objects::{self, TransferState, send_transfer::SendRequestState},
    tokio_runtime,
    window::Window,
};

use adw::prelude::*;
use adw::subclass::prelude::*;
use formatx::formatx;
use gettextrs::{gettext, ngettext};
use gtk::{gio, glib, glib::clone};
use rqs_lib::channel::{ChannelMessage, MessageClient};

fn get_model_item_from_listbox_row<T>(
    model: &gio::ListStore,
    list_box: &gtk::ListBox,
    row: &gtk::ListBoxRow,
) -> Option<T>
where
    T: IsA<glib::Object>,
{
    let mut pos = 0;
    while let Some(x) = list_box.row_at_index(pos) {
        if x == *row {
            break;
        }
        pos = pos + 1;
    }

    model
        .item(pos as u32)
        .and_then(|it| it.downcast::<T>().ok())
}

/// Don't try to reuse a ListBoxRow...\
/// ListBoxRow can be attached to a different model's widget
fn get_listbox_row_from_model_item<T>(
    model: &gio::ListStore,
    list_box: &gtk::ListBox,
    model_item: &T,
) -> Option<gtk::ListBoxRow>
where
    T: IsA<glib::Object>,
{
    let mut pos = 0;
    while let Some(x) = model.item(pos) {
        if x.downcast_ref::<T>()? == model_item {
            break;
        }
        pos = pos + 1;
    }

    list_box.row_at_index(pos as i32)
}

pub fn handle_recipient_card_clicked(win: &Window, list_box: &gtk::ListBox, row: &gtk::ListBoxRow) {
    let imp = win.imp();

    let model_item =
        get_model_item_from_listbox_row::<SendRequestState>(&imp.recipient_model, list_box, row)
            .expect("Index should be valid since model and ListBox are related");

    emit_send_request(win, &model_item);

    // Only reset this on Cancelled
    row.set_activatable(false);
}

pub(crate) fn emit_send_request(win: &Window, model_item: &SendRequestState) {
    if model_item.is_active() {
        return;
    }
    let imp = win.imp();

    let endpoint_info = model_item.endpoint_info();
    let alt_endpoint_info = model_item.imp().alt_endpoint_info.borrow().clone();
    let files_to_send = model_item.imp().files.borrow().clone();
    let text_to_send = model_item.imp().text.borrow().clone();

    let outbound_payload = if let Some((text, text_type)) = text_to_send {
        rqs_lib::OutboundPayload::Text { text, text_type }
    } else {
        rqs_lib::OutboundPayload::Files(files_to_send)
    };

    // Only one transfer at a time is supported by the protocol
    // Whether it be receiving or sending
    let will_be_queued = imp
        .recipient_model
        .iter::<SendRequestState>()
        .filter_map(|it| it.ok())
        .find(|it| match it.transfer_state() {
            TransferState::RequestedForConsent | TransferState::OngoingTransfer => true,
            _ => false,
        })
        .is_some();
    if will_be_queued {
        model_item.set_transfer_state(TransferState::Queued);
    } else {
        model_item.set_transfer_state(TransferState::RequestedForConsent);
    }

    tokio_runtime().spawn(clone!(
        #[weak(rename_to = payload_sender)]
        imp.payload_sender,
        // #[weak]
        // model_item,
        async move {
            // FIXME: Set Failed state on Err and update UI on Failed state change
            // model_item.set_transfer_state(TransferState::Failed);
            let primary_addr = if endpoint_info.id.starts_with("bluetooth://") {
                endpoint_info.ip.clone().unwrap_or_else(|| endpoint_info.id.clone())
            } else {
                format!(
                    "{}:{}",
                    endpoint_info.ip.clone().unwrap_or_default(),
                    endpoint_info.port.clone().unwrap_or_default()
                )
            };
            let fallback_addr = alt_endpoint_info
                .as_ref()
                .map(|alt| {
                    if alt.id.starts_with("bluetooth://") {
                        alt.ip.clone().unwrap_or_else(|| alt.id.clone())
                    } else {
                        format!(
                            "{}:{}",
                            alt.ip.clone().unwrap_or_default(),
                            alt.port.clone().unwrap_or_default()
                        )
                    }
                })
                .or_else(|| {
                    (endpoint_info.id.starts_with("bluetooth://")
                        && primary_addr != endpoint_info.id)
                        .then(|| endpoint_info.id.clone())
                });
            let classic_fallback_addr = alt_endpoint_info.as_ref().and_then(|alt| {
                (alt.id.starts_with("bluetooth://")
                    && alt.ip.as_deref().is_some_and(|route| route.starts_with("ble-l2cap://")))
                    .then(|| alt.id.clone())
            });

            payload_sender
                .lock()
                .await
                .as_mut()
                .expect("RQS .payload_sender must be set")
                .send(rqs_lib::SendInfo {
                    endpoint_id: (endpoint_info.id.starts_with("bluetooth://")
                        && endpoint_info.fullname.len() == 4)
                        .then(|| endpoint_info.fullname.clone())
                        .or_else(|| {
                            alt_endpoint_info.as_ref().and_then(|alt| {
                                (alt.id.starts_with("bluetooth://") && alt.fullname.len() == 4)
                                    .then(|| alt.fullname.clone())
                            })
                        }),
                    id: endpoint_info.id.clone(),
                    name: endpoint_info
                        .name
                        .clone()
                        .unwrap_or(gettext("Unknown device")),
                    addr: primary_addr,
                    fallback_addr,
                    classic_fallback_addr,
                    ob: outbound_payload,
                })
                .await
                .unwrap();
        }
    ));
}

pub fn create_recipient_card(
    win: &Window,
    _model: &gio::ListStore,
    model_item: &SendRequestState,
    init_model_state: Option<()>,
) -> adw::Bin {
    let imp = win.imp();

    if init_model_state.is_some() {
        model_item.set_device_name(model_item.endpoint_info().name.clone().unwrap_or_default());

        let send_text = imp.send_text.borrow().clone();
        if let Some((text, text_type)) = send_text {
            // Sending text
            *model_item.imp().text.borrow_mut() = Some((text.clone(), text_type));

            let eta_estimator = &model_item.imp().eta;
            eta_estimator.borrow_mut().reset_with(Some(text.len()));
        } else {
            // Sending files
            let files_to_send = imp
                .manage_files_model
                .iter::<gio::File>()
                .filter_map(|it| it.ok())
                .filter_map(|it| it.path())
                .map(|it| it.to_string_lossy().to_string())
                .collect::<Vec<_>>();
            *model_item.imp().files.borrow_mut() = files_to_send;

            let eta_estimator = &model_item.imp().eta;
            if eta_estimator.borrow().total_len == 0 {
                let total_size = imp
                    .manage_files_model
                    .iter::<gio::File>()
                    .filter_map(|it| it.ok())
                    .filter_map(|it| {
                        it.query_info(
                            gio::FILE_ATTRIBUTE_STANDARD_SIZE,
                            gio::FileQueryInfoFlags::NONE,
                            None::<&gio::Cancellable>,
                        )
                        .ok()
                    })
                    .map(|it| it.size() as usize)
                    .fold(0, |acc, x| acc + x);

                eta_estimator.borrow_mut().reset_with(Some(total_size));
            }
        }

        if model_item.endpoint_info().present.is_some() {
            let title = model_item
                .endpoint_info()
                .name
                .clone()
                .unwrap_or(gettext("Unknown device").into());
            model_item.set_device_name(title.clone());
        }
    }

    // `card` style will be applied with `boxed-list*` on ListBox
    // v/h-align would prevent the card from expanding when space is available
    let root_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .margin_start(12)
        .margin_end(12)
        .margin_top(12)
        .margin_bottom(12)
        .spacing(12)
        .build();
    let root_bin = adw::Bin::builder().child(&root_box).build();

    let device_avatar = adw::Avatar::builder().show_initials(true).size(48).build();
    model_item
        .bind_property("device-name", &device_avatar, "text")
        .sync_create()
        .build();
    root_box.append(&device_avatar);

    let right_box = gtk::Box::builder().build();
    root_box.append(&right_box);

    let main_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .valign(gtk::Align::Center)
        .hexpand(true)
        .spacing(4)
        .build();
    right_box.append(&main_box);

    let title_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .halign(gtk::Align::Start)
        .valign(gtk::Align::Center)
        .spacing(6)
        .build();
    let device_type_icon = gtk::Image::builder()
        .icon_name(crate::utils::device_type_icon_name(
            model_item.endpoint_info().rtype.as_ref(),
        ))
        .css_classes(["dim-label"])
        .build();
    let title_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .wrap(true)
        .css_classes(["title-4"])
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    model_item
        .bind_property("device-name", &title_label, "label")
        .sync_create()
        .build();
    let medium_badge = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .valign(gtk::Align::Center)
        .build();
    let initial_medium = if model_item.endpoint_info().id.starts_with("bluetooth://") {
        "Bluetooth"
    } else {
        "Wi-Fi LAN"
    };
    crate::utils::apply_medium_badge_style(&medium_badge, initial_medium);
    title_row.append(&device_type_icon);
    title_row.append(&title_label);
    title_row.append(&medium_badge);

    let result_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .wrap(true)
        .visible(false)
        .build();
    let unavailability_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .wrap(true)
        .label(&gettext("Unavailable"))
        .visible(false)
        .css_classes(["dimmed"])
        .build();
    let pincode_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .wrap(true)
        .visible(false)
        .css_classes(["dimmed", "monospace"])
        .build();
    main_box.append(&title_row);
    if let Some(address) = model_item.endpoint_info().id.strip_prefix("bluetooth://") {
        main_box.append(
            &gtk::Label::builder()
                .halign(gtk::Align::Start)
                .label(format!("Bluetooth · {address}"))
                .css_classes(["dimmed", "caption"])
                .selectable(true)
                .build(),
        );
    }
    main_box.append(&result_label);
    main_box.append(&unavailability_label);
    main_box.append(&pincode_label);

    let loading_spinner = adw::Spinner::builder()
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Center)
        .width_request(20)
        .height_request(20)
        .visible(false)
        .build();

    model_item.connect_transfer_state_notify(clone!(
        #[weak]
        imp,
        #[weak]
        result_label,
        #[weak]
        loading_spinner,
        move |model_item| {
            match model_item.transfer_state() {
                TransferState::Queued => {
                    loading_spinner.set_visible(false);
                    result_label.set_visible(true);
                    result_label.set_label(&gettext("Queued"));
                    result_label.set_css_classes(&[]);
                }
                TransferState::RequestedForConsent => {
                    loading_spinner.set_visible(true);
                    if model_item.event().is_none() {
                        result_label.set_visible(true);
                        result_label.set_label(&gettext("Connecting…"));
                        result_label.set_css_classes(&["dimmed"]);
                    }
                }
                _ => {
                    loading_spinner.set_visible(false);
                }
            }

            // Prevent exiting the recipients view until all transfers
            // are settled
            let is_transfer_active = imp
                .recipient_model
                .iter::<SendRequestState>()
                .filter_map(|it| it.ok())
                .find(|it| match it.transfer_state() {
                    TransferState::Queued
                    | TransferState::RequestedForConsent
                    | TransferState::OngoingTransfer => true,
                    TransferState::AwaitingConsentOrIdle
                    | TransferState::Failed
                    | TransferState::Done => false,
                })
                .is_some();
            if is_transfer_active {
                imp.select_recipients_dialog.set_can_close(false);
            } else {
                imp.select_recipients_dialog.set_can_close(true);
            }
        }
    ));

    let progress_bar = gtk::ProgressBar::builder().visible(false).build();
    main_box.append(&progress_bar);

    let eta_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .wrap(true)
        .visible(false)
        .css_classes(["caption", "dim-label"])
        .build();
    main_box.append(&eta_label);

    let id = model_item.endpoint_info().id.clone();

    root_box.append(&adw::Bin::builder().hexpand(true).build());
    root_box.append(&loading_spinner);

    let retry_button = gtk::Button::builder()
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Center)
        .icon_name("view-refresh-symbolic")
        .css_classes(["circular", "flat"])
        .tooltip_text(&gettext("Retry"))
        .visible(false)
        .build();
    root_box.append(&retry_button);
    retry_button.connect_clicked(clone!(
        #[weak]
        imp,
        #[weak]
        model_item,
        move |button| {
            button.set_visible(false);
            emit_send_request(&imp.obj(), &model_item);
        }
    ));

    let cancel_transfer_button = gtk::Button::builder()
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Center)
        .icon_name("cross-large-symbolic")
        .css_classes(["circular", "flat"])
        .tooltip_text(&gettext("Cancel"))
        .visible(false)
        .build();
    root_box.append(&cancel_transfer_button);

    cancel_transfer_button.connect_clicked(clone!(
        #[weak(rename_to = rqs)]
        imp.rqs,
        #[strong]
        id,
        move |_button| {
            let mut guard = rqs.blocking_lock();
            if let Some(rqs) = guard.as_mut() {
                _ = rqs
                    .message_sender
                    .send(ChannelMessage {
                        id: id.clone(),
                        msg: rqs_lib::channel::Message::Lib {
                            action: rqs_lib::channel::TransferAction::TransferCancel,
                        },
                    })
                    .inspect_err(|err| tracing::error!(%err));
            }
        }
    ));

    fn set_progress_bar_fraction(progress_bar: &gtk::ProgressBar, client_msg: &MessageClient) {
        if let Some(metadata) = &client_msg.metadata {
            if metadata.total_bytes > 0 {
                progress_bar.set_fraction(metadata.ack_bytes as f64 / metadata.total_bytes as f64);
            }
        }
    }

    fn set_row_activatable(
        model_item: &SendRequestState,
        row: Option<&gtk::ListBoxRow>,
        activatable: bool,
    ) {
        if let Some(row) = row {
            if model_item.endpoint_info().present.is_none() {
                row.set_activatable(false);
            } else {
                row.set_activatable(activatable);
            }
        }
    }

    model_item.connect_endpoint_info_notify(clone!(
        #[weak]
        win,
        #[weak]
        retry_button,
        #[weak]
        unavailability_label,
        #[weak]
        device_type_icon,
        move |model_item| {
            let imp = win.imp();
            let is_idle_card = model_item.transfer_state() == TransferState::AwaitingConsentOrIdle;
            if let Some(row) = get_listbox_row_from_model_item::<SendRequestState>(
                &imp.recipient_model,
                &imp.recipient_listbox,
                model_item,
            ) {
                set_row_activatable(model_item, Some(&row), is_idle_card);
            };

            let endpoint_info = model_item.endpoint_info();
            device_type_icon.set_icon_name(Some(crate::utils::device_type_icon_name(
                endpoint_info.rtype.as_ref(),
            )));
            if endpoint_info.present.is_none() {
                retry_button.set_sensitive(false);
                unavailability_label.set_visible(is_idle_card);
            } else {
                retry_button.set_sensitive(true);
                unavailability_label.set_visible(false);

                // Update device name on re-connection
                let title = endpoint_info
                    .name
                    .as_ref()
                    .map(|s| s.as_str())
                    .unwrap_or("Unknown Device");
                model_item.set_device_name(title);
            }
        }
    ));
    model_item.connect_event_notify(clone!(
        #[weak]
        imp,
        #[weak]
        medium_badge,
        move |model_item| {
            use rqs_lib::TransferState as RqsState;

            let eta_estimator = model_item.imp().eta.as_ref();

            if let Some(event_msg) = model_item.event() {
                if let Some(medium) = event_msg.transport_medium() {
                    crate::utils::apply_medium_badge_style(&medium_badge, medium);
                }
                let client_msg = event_msg.msg.as_client_unchecked();
                let state = client_msg.state.as_ref().unwrap_or(&RqsState::Initial);

                match state {
                    RqsState::Initial => {}
                    RqsState::ReceivedConnectionRequest => {}
                    RqsState::SentUkeyServerInit => {}
                    RqsState::SentPairedKeyEncryption => {}
                    RqsState::ReceivedUkeyClientFinish => {}
                    RqsState::SentConnectionResponse => {}
                    RqsState::SentPairedKeyResult => {}
                    RqsState::ReceivedPairedKeyResult => {}
                    RqsState::WaitingForUserConsent => {}
                    RqsState::ReceivingFiles => {}
                    RqsState::SentUkeyClientInit
                    | RqsState::SentUkeyClientFinish
                    | RqsState::SentIntroduction => {
                        model_item.set_transfer_state(TransferState::RequestedForConsent);

                        let listbox_row = get_listbox_row_from_model_item::<SendRequestState>(
                            &imp.recipient_model,
                            &imp.recipient_listbox,
                            model_item,
                        );
                        set_row_activatable(model_item, listbox_row.as_ref(), false);

                        unavailability_label.set_visible(false);
                        retry_button.set_visible(false);

                        cancel_transfer_button.set_sensitive(true);
                        cancel_transfer_button.set_visible(true);
                        loading_spinner.set_visible(true);

                        let is_upgrading = event_msg
                            .transport_medium()
                            .is_some_and(|m| m.starts_with("Upgrading"));

                        result_label.set_visible(true);
                        if is_upgrading {
                            result_label.set_label(&gettext("Preparing high-speed transfer…"));
                            result_label.set_css_classes(&["accent"]);
                            pincode_label.set_visible(false);
                        } else {
                            result_label.set_label(&gettext("Requested"));
                            result_label.set_css_classes(&["accent"]);

                            pincode_label.set_visible(true);
                            pincode_label.set_label(
                                &formatx!(
                                    gettext("Code: {}"),
                                    client_msg
                                        .metadata
                                        .as_ref()
                                        .map(|it| it.pin_code.as_ref().map(|it| it.as_str()))
                                        .flatten()
                                        .unwrap_or("???")
                                )
                                .unwrap_or_else(|_| "badly formatted locale string".into()),
                            );
                        }

                        eta_estimator.borrow_mut().reset_with(None);
                    }
                    RqsState::SendingFiles => {
                        model_item.set_transfer_state(TransferState::OngoingTransfer);

                        loading_spinner.set_visible(false);
                        cancel_transfer_button.set_visible(true);
                        result_label.set_visible(false);
                        unavailability_label.set_visible(false);
                        pincode_label.set_visible(false);
                        retry_button.set_visible(false);

                        let eta_text = {
                            if let Some(metadata) = &client_msg.metadata {
                                eta_estimator.borrow_mut().step_with(metadata.ack_bytes);
                            }

                            eta_estimator.borrow().progress_summary_fmt()
                        };
                        eta_label.set_visible(true);
                        eta_label.set_label(&eta_text);

                        progress_bar.set_visible(true);
                        set_progress_bar_fraction(&progress_bar, &client_msg);
                    }
                    RqsState::Disconnected => {
                        model_item.set_transfer_state(TransferState::Failed);
                        // FIXME: Wait for 5~10 seconds after a send and timeout
                        // if did not receive SendingFiles within that timeframe
                        // This is how google does it in their client

                        loading_spinner.set_visible(false);
                        progress_bar.set_visible(false);
                        cancel_transfer_button.set_visible(false);
                        eta_label.set_visible(false);
                        unavailability_label.set_visible(false);
                        pincode_label.set_visible(false);

                        retry_button.set_visible(true);

                        result_label.set_visible(true);
                        result_label
                            .set_label(client_msg.error.as_deref().unwrap_or(&gettext("Failed")));
                        result_label.set_css_classes(&["error"]);
                    }
                    RqsState::Rejected => {
                        model_item.set_transfer_state(TransferState::Failed);
                        // Outbound(Reject) is not handled on lib side
                        // rqs_lib::hdl::outbound: Cannot process: consent denied: Reject
                    }
                    RqsState::Cancelled => {
                        model_item.set_transfer_state(TransferState::AwaitingConsentOrIdle);

                        let listbox_row = get_listbox_row_from_model_item::<SendRequestState>(
                            &imp.recipient_model,
                            &imp.recipient_listbox,
                            model_item,
                        );
                        set_row_activatable(model_item, listbox_row.as_ref(), true);

                        loading_spinner.set_visible(false);
                        progress_bar.set_visible(false);
                        cancel_transfer_button.set_visible(false);
                        eta_label.set_visible(false);
                        result_label.set_visible(false);
                        retry_button.set_visible(false);
                        pincode_label.set_visible(false);

                        unavailability_label
                            .set_visible(model_item.endpoint_info().present.is_none());

                        model_item.set_event(None::<objects::ChannelMessage>);
                    }
                    RqsState::Finished => {
                        model_item.set_transfer_state(TransferState::Done);

                        loading_spinner.set_visible(false);
                        cancel_transfer_button.set_visible(false);
                        progress_bar.set_visible(false);
                        eta_label.set_visible(false);
                        retry_button.set_visible(false);
                        unavailability_label.set_visible(false);
                        pincode_label.set_visible(false);

                        let finished_text = {
                            if let Some((_, text_type)) = model_item.imp().text.borrow().as_ref() {
                                if text_type == &rqs_lib::TextPayloadType::Url {
                                    gettext("Link sent")
                                } else {
                                    gettext("Text sent")
                                }
                            } else {
                                let file_count = model_item.imp().files.borrow().len();
                                formatx!(
                                    ngettext("Sent {} file", "Sent {} files", file_count as u32),
                                    file_count
                                )
                                .unwrap_or_else(|_| "badly formatted locale string".into())
                            }
                        };

                        result_label.set_visible(true);
                        result_label.set_label(&finished_text);
                        result_label.set_css_classes(&["accent"]);

                        let hist_medium = event_msg
                            .transport_medium()
                            .unwrap_or("Wi-Fi LAN")
                            .to_string();
                        let hist_bytes = client_msg
                            .metadata
                            .as_ref()
                            .map(|m| m.total_bytes)
                            .unwrap_or_default();
                        let hist_peer = model_item.device_name().to_string();
                        if let Some((text, _)) = model_item.imp().text.borrow().as_ref() {
                            crate::history::record_history(crate::history::HistoryEntry {
                                timestamp: crate::history::now_timestamp(),
                                direction: "sent".into(),
                                peer_name: hist_peer,
                                summary: text.lines().next().unwrap_or_default().chars().take(60).collect(),
                                total_bytes: text.len() as u64,
                                medium: hist_medium,
                                path: None,
                                text: Some(text.clone()),
                            });
                        } else {
                            let files = model_item.imp().files.borrow();
                            let first_path = files.first().cloned();
                            let summary = if files.len() == 1 {
                                std::path::Path::new(&files[0])
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| finished_text.clone())
                            } else {
                                format!("{} files", files.len())
                            };
                            crate::history::record_history(crate::history::HistoryEntry {
                                timestamp: crate::history::now_timestamp(),
                                direction: "sent".into(),
                                peer_name: hist_peer,
                                summary,
                                total_bytes: hist_bytes,
                                medium: hist_medium,
                                path: first_path,
                                text: None,
                            });
                        }
                    }
                };
            }
        }
    ));

    // Set initial widget state based on model's state
    model_item.notify_endpoint_info();
    model_item.notify_event();

    root_bin
}
