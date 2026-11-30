/*
 * Ranger - Web Worker running the DOM sink analysis off the popup's UI thread.
 * Message in:  {id, files: [{name, code}]}
 * Messages out: {id, progress, total, name} ... then {id, done: true, results: [...]}
 */
importScripts("dist/acorn.js", "dist/acorn-walk.js", "sinks.js");

self.onmessage = (e) => {
  const { id, files } = e.data || {};
  const list = Array.isArray(files) ? files : [];
  const results = [];
  list.forEach((f, i) => {
    self.postMessage({ id, progress: i, total: list.length, name: f.name });
    try {
      results.push(RangerSinks.analyze(f.code, f.name));
    } catch (err) {
      results.push({ file: f.name, findings: [], parsed: false, error: String((err && err.message) || err) });
    }
  });
  self.postMessage({ id, done: true, results });
};
