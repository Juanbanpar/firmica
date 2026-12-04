let preview;

self.onmessage = async ({ data }) => {
    try {
        if (data.pdf) {
            await wasm_bindgen({ module_or_path: data.wasm });
            preview = new wasm_bindgen.Preview(data.pdf);
        }
        const [width, height, rgba, ...transform] = preview.render_page(data.page);
        self.postMessage({ width, height, rgba, transform, pages: preview.pages() }, [rgba.buffer]);
    } catch {
        self.postMessage({ failed: true });
    }
};
