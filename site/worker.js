// Runs Python and sentineld off the page's thread. Everything is loaded from this site.
import { loadPyodide } from "./pyodide/pyodide.mjs";

const ready = (async () => {
  const [py, zip, demo] = await Promise.all([
    loadPyodide({ indexURL: new URL("./pyodide/", import.meta.url).href }),
    fetch(new URL("./sentineld.zip", import.meta.url)).then((r) => r.arrayBuffer()),
    fetch(new URL("./demo.py", import.meta.url)).then((r) => r.text()),
  ]);
  py.unpackArchive(zip, "zip");
  py.FS.writeFile("demo.py", demo);
  return py.pyimport("demo");
})();

ready.then(() => postMessage({ ready: true }), (e) => postMessage({ failed: String(e).slice(-400) }));

onmessage = async ({ data: { id, call, args } }) => {
  const demo = await ready;
  const start = performance.now();
  try {
    const result = JSON.parse(demo[call](...args));
    postMessage({ id, result, ms: performance.now() - start });
  } catch (e) {
    postMessage({ id, error: String(e).slice(-400) });
  }
};
