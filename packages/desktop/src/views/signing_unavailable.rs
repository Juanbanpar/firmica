use dioxus::prelude::*;

#[component]
pub fn LocalSigning() -> Element {
    rsx! { main { class: "page",
        h1 { "Sign a document / Firmar un documento" }
        p { "Local signing is unavailable on this platform. / La firma local no está disponible en esta plataforma." }
    } }
}
