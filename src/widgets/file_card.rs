use adw::prelude::*;
use adw::subclass::prelude::*;
use formatx::formatx;
use gettextrs::{gettext, ngettext};
use gtk::{
    gdk,
    gio::{self, FileQueryInfoFlags},
    glib::{self, clone},
};

use crate::{tokio_runtime, window::Window};

// These are the icons that Files/nautilus uses
// https://gitlab.gnome.org/GNOME/adwaita-icon-theme/-/tree/master/Adwaita/scalable?ref_type=heads
pub const ADWAITA_MIMETYPE_ICON_NAMES: [&str; 27] = [
    "application-certificate",
    "application-x-addon",
    "application-x-executable",
    "application-x-firmware",
    "application-x-generic",
    "application-x-sharedlib",
    "audio-x-generic",
    "font-x-generic",
    "image-x-generic",
    "inode-directory",
    "inode-symlink",
    "model",
    "package-x-generic",
    "text-html",
    "text-x-generic",
    "text-x-preview",
    "text-x-script",
    "video-x-generic",
    "x-office-addressbook",
    "x-office-document-template",
    "x-office-document",
    "x-office-drawing",
    "x-office-presentation-template",
    "x-office-presentation",
    "x-office-spreadsheet-template",
    "x-office-spreadsheet",
    "x-package-repository",
];

pub fn get_mimetype_icon_name(file: &gio::File, symbolic: bool) -> Option<String> {
    let themed_icon = file
        .query_info(
            "standard::icon",
            FileQueryInfoFlags::NONE,
            gio::Cancellable::NONE,
        )
        .ok()?
        .icon()
        .and_downcast::<gio::ThemedIcon>()?;

    let icon = themed_icon
        .names()
        .into_iter()
        .map(|it| it.to_string())
        .find_map(|it| {
            for f in ADWAITA_MIMETYPE_ICON_NAMES {
                if format!("{f}-symbolic") == it {
                    return if symbolic {
                        Some(it)
                    } else {
                        Some(it.replace("-symbolic", ""))
                    };
                }
            }
            None
        });

    Some(icon?)
}

pub fn update_manage_files_summary(header: &adw::PreferencesGroup, model: &gio::ListStore) {
    let count = model.n_items();
    let total_bytes: u64 = model
        .iter::<gio::File>()
        .filter_map(|it| it.ok())
        .map(|file| {
            file.query_info(
                gio::FILE_ATTRIBUTE_STANDARD_SIZE,
                FileQueryInfoFlags::NONE,
                gio::Cancellable::NONE,
            )
            .map(|info| info.size().max(0) as u64)
            .unwrap_or_default()
        })
        .sum();
    let count_text = formatx!(ngettext("{} File", "{} Files", count), count as usize)
        .unwrap_or_else(|_| format!("{count} Files"));
    if total_bytes > 0 {
        header.set_title(&format!(
            "{count_text} · {}",
            human_bytes::human_bytes(total_bytes as f64)
        ));
        let hint = if total_bytes <= 512 * 1024 {
            gettext("Small payload · Instant Bluetooth or Wi-Fi LAN")
        } else {
            gettext("High-speed Wi-Fi LAN / Wi-Fi Direct")
        };
        header.set_description(Some(&hint));
    } else {
        header.set_title(&count_text);
        header.set_description(None);
    }
}

pub fn create_file_card(win: &Window, model: &gio::ListStore, model_item: &gio::File) -> adw::Bin {
    let imp = win.imp();

    let root_bin = adw::Bin::new();
    let _box = gtk::Box::builder().build();
    let root_box = gtk::Box::builder()
        .margin_start(12)
        .margin_end(12)
        .margin_top(10)
        .margin_bottom(10)
        .spacing(12)
        .build();
    root_bin.set_child(Some(&_box));
    _box.append(&root_box);

    let file_info = model_item
        .query_info(
            "standard::size,standard::content-type",
            FileQueryInfoFlags::NONE,
            gio::Cancellable::NONE,
        )
        .ok();
    let file_size = file_info
        .as_ref()
        .map(|info| info.size().max(0) as u64)
        .unwrap_or_default();
    let is_image = file_info
        .as_ref()
        .and_then(|info| info.content_type())
        .is_some_and(|ct| ct.starts_with("image/"));

    let avatar_bin = adw::Bin::builder()
        .width_request(48)
        .height_request(48)
        .valign(gtk::Align::Center)
        .overflow(gtk::Overflow::Hidden)
        .build();
    let file_avatar = gtk::Image::builder()
        .icon_name(
            &get_mimetype_icon_name(&model_item, false).unwrap_or("application-x-generic".into()),
        )
        .pixel_size(48)
        .css_classes(["icon-dropshadow"])
        .build();
    avatar_bin.set_child(Some(&file_avatar));
    root_box.append(&avatar_bin);

    if is_image && file_size <= 25 * 1024 * 1024 {
        if let Some(path) = model_item.path() {
            glib::spawn_future_local(clone!(
                #[weak]
                avatar_bin,
                async move {
                    let loaded = tokio_runtime()
                        .spawn_blocking(move || fs_err::read(&path).ok())
                        .await
                        .ok()
                        .flatten();
                    if let Some(bytes) = loaded {
                        if let Ok(texture) =
                            gdk::Texture::from_bytes(&glib::Bytes::from_owned(bytes))
                        {
                            let picture = gtk::Picture::builder()
                                .paintable(&texture)
                                .content_fit(gtk::ContentFit::Cover)
                                .width_request(48)
                                .height_request(48)
                                .css_classes(["card"])
                                .build();
                            avatar_bin.set_child(Some(&picture));
                        }
                    }
                }
            ));
        }
    }

    let text_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .valign(gtk::Align::Center)
        .hexpand(true)
        .spacing(2)
        .build();

    let filename_label = gtk::Label::builder()
        .label(
            model_item
                .basename()
                .expect("Derived GFile from uri/path should be valid")
                .to_string_lossy(),
        )
        .xalign(0.)
        .hexpand(true)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::Char)
        .build();
    text_box.append(&filename_label);

    if file_size > 0 {
        let size_label = gtk::Label::builder()
            .label(&human_bytes::human_bytes(file_size as f64))
            .xalign(0.)
            .css_classes(["caption", "dim-label"])
            .build();
        text_box.append(&size_label);
    }
    root_box.append(&text_box);

    let remove_file_button = gtk::Button::builder()
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Center)
        .icon_name("cross-large-symbolic")
        .css_classes(["flat", "circular"])
        .tooltip_text(&gettext("Remove"))
        .build();
    root_box.append(&remove_file_button);

    remove_file_button.connect_clicked(clone!(
        #[weak]
        imp,
        #[weak]
        model,
        #[weak]
        model_item,
        move |_| {
            if let Some(pos) = model.find(&model_item) {
                model.remove(pos);
            }

            update_manage_files_summary(&imp.manage_files_header, &model);

            if model.n_items() == 0 {
                imp.main_nav_view.pop();
            }
        }
    ));

    root_bin
}
