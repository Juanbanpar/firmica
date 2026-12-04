//! GTK file drops keep the paths on the native side of the WebView boundary.

use dioxus::{desktop::wry::WebViewExtUnix, prelude::*};
use gtk::{gdk, glib, prelude::*};
use std::{cell::RefCell, path::PathBuf, rc::Rc};

struct FileDrop {
    x: i32,
    y: i32,
    paths: Vec<PathBuf>,
}

#[derive(Clone)]
pub(crate) struct FileDrops(Rc<RefCell<Option<async_channel::Sender<FileDrop>>>>);

pub(crate) fn install() -> FileDrops {
    let target = FileDrops(Rc::new(RefCell::new(None)));
    let listener = target.0.clone();
    let webview = dioxus::desktop::window().webview.webview();

    webview.drag_dest_set(
        gtk::DestDefaults::empty(),
        &[gtk::TargetEntry::new(
            "text/uri-list",
            gtk::TargetFlags::empty(),
            0,
        )],
        gdk::DragAction::COPY,
    );
    webview.connect_drag_motion(|view, context, _, _, time| {
        let action = if view.drag_dest_find_target(context, None).is_some() {
            gdk::DragAction::COPY
        } else {
            gdk::DragAction::empty()
        };
        context.drag_status(action, time);
        true
    });
    webview.connect_drag_drop(|view, context, _, _, time| {
        if let Some(target) = view.drag_dest_find_target(context, None) {
            view.drag_get_data(context, &target, time);
        } else {
            context.drag_finish(false, false, time);
        }
        true
    });
    webview.connect_drag_data_received(move |view, context, x, y, data, _, time| {
        view.stop_signal_emission_by_name("drag-data-received");
        let paths: Vec<_> = data
            .uris()
            .iter()
            .filter_map(|uri| glib::filename_from_uri(uri).ok())
            .filter_map(|(path, host)| {
                (path.is_absolute()
                    && host.is_none_or(|host| host.eq_ignore_ascii_case("localhost")))
                .then_some(path)
            })
            // Keep one extra entry so the queue can report that it reached its limit.
            .take(super::signing::MAX_BATCH_DOCUMENTS + 1)
            .collect();
        let accepted = !paths.is_empty()
            && listener
                .borrow()
                .as_ref()
                .is_some_and(|sender| sender.try_send(FileDrop { x, y, paths }).is_ok());
        context.drag_finish(accepted, false, time);
    });

    target
}

/// Handle drops over a mounted drop zone. The WebView only receives coordinates.
pub(crate) fn use_file_drop(id: &'static str, on_drop: EventHandler<Vec<PathBuf>>) {
    let drops = use_context::<FileDrops>().0;
    let (sender, receiver) = use_hook(|| {
        let (sender, receiver) = async_channel::bounded(1);
        drops.replace(Some(sender.clone()));
        (sender, receiver)
    });
    use_drop(move || {
        let mut listener = drops.borrow_mut();
        if listener
            .as_ref()
            .is_some_and(|current| current.same_channel(&sender))
        {
            listener.take();
        }
    });
    use_future(move || {
        let receiver = receiver.clone();
        async move {
            while let Ok(FileDrop { x, y, paths }) = receiver.recv().await {
                let check = document::eval(
                    "const [x, y, id] = await dioxus.recv();
                     return document.elementFromPoint(x, y)?.closest('.drop-zone')?.id === id;",
                );
                if check.send((x, y, id)).is_ok() && check.join::<bool>().await.unwrap_or(false) {
                    on_drop.call(paths);
                }
            }
        }
    });
}
