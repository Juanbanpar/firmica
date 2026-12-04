const config = await dioxus.recv();
const canvas = document.getElementById(config.canvas);
if (!canvas) return;

const abort = new AbortController();
const observer = new MutationObserver(() => {
    if (!canvas.isConnected) abort.abort();
});
observer.observe(document.body, { childList: true, subtree: true });
const failTimer = setTimeout(() => abort.abort(), 15000);
const stopped = new Promise(resolve => {
    abort.signal.addEventListener("abort", () => resolve(null), { once: true });
});
const receive = () => Promise.race([dioxus.recv(), stopped]);
let worker;
let url;

try {
    const load = async (name, binary = false) => {
        const response = await fetch(config.assets + "/" + name, { signal: abort.signal });
        if (!response.ok) throw new Error("Missing renderer");
        return binary ? response.arrayBuffer() : response.text();
    };
    const [glue, adapter, wasm] = await Promise.all([
        load("renderer.js"),
        load("worker.js"),
        load("renderer_bg.wasm", true),
    ]);
    const pdf = new Uint8Array(config.length);
    for (let offset = 0; offset < pdf.length;) {
        const chunk = await receive();
        if (chunk === null) return;
        const binary = atob(chunk);
        for (let i = 0; i < binary.length; i++) pdf[offset++] = binary.charCodeAt(i);
    }
    url = URL.createObjectURL(new Blob([glue, "\n", adapter], { type: "text/javascript" }));
    worker = new Worker(url);

    const render = (request, transfer = []) => new Promise((resolve, reject) => {
        const timer = setTimeout(() => abort.abort(), 10000);
        const finish = (callback, value) => {
            clearTimeout(timer);
            abort.signal.removeEventListener("abort", cancel);
            callback(value);
        };
        const cancel = () => finish(reject, new Error("Preview cancelled"));
        if (abort.signal.aborted) {
            cancel();
            return;
        }
        abort.signal.addEventListener("abort", cancel, { once: true });
        worker.onerror = cancel;
        worker.onmessage = ({ data }) => finish(data.failed ? reject : resolve, data);
        worker.postMessage(request, transfer);
    });

    clearTimeout(failTimer);
    let page = config.page;
    let result = await render({ page, pdf, wasm }, [pdf.buffer, wasm]);
    while (canvas.isConnected) {
        canvas.width = result.width;
        canvas.height = result.height;
        canvas.parentElement.style.setProperty("--pdf-aspect", result.width / result.height);
        canvas.getContext("2d").putImageData(
            new ImageData(new Uint8ClampedArray(result.rgba.buffer), result.width, result.height),
            0, 0,
        );
        dioxus.send({ page, pages: result.pages, transform: result.transform });
        if (config.single_page) {
            await receive();
            break;
        }
        page = await receive();
        if (page === null) break;
        result = await render({ page });
    }
} catch {
    // Surface only a user-actionable failure. Document data never enters logs.
} finally {
    abort.abort();
    observer.disconnect();
    clearTimeout(failTimer);
    if (worker) worker.terminate();
    if (url) URL.revokeObjectURL(url);
}
