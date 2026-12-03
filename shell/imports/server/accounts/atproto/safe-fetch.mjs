// Preserve the original URL for TLS/DPoP, pin the checked DNS result through Sandstorm's
// existing dispatcher, and never follow an implicit redirect with token/assertion material.
export function makeAtprotoSafeFetch(db, withSsrfSafeFetch) {
  return async function atprotoSafeFetch(input, init) {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.protocol !== "https:" || url.username || url.password) {
      throw new Error("ATProto requires HTTPS endpoints");
    }
    const body = request.body ? await request.arrayBuffer() : undefined;
    if (body && body.byteLength > 256 * 1024) throw new Error("ATProto request too large");
    return withSsrfSafeFetch(db, url.href, {
      method: request.method, headers: request.headers, body,
      signal: request.signal, redirect: "manual", timeoutMs: 15000, allowProxy: false,
    }, async (response) => {
      const redirect = [301, 302, 303, 307, 308].includes(response.status);
      if (redirect && (request.redirect !== "manual" ||
          !["GET", "HEAD"].includes(request.method) || request.headers.has("authorization") ||
          request.headers.has("dpop") || request.headers.has("cookie"))) {
        throw new Error("ATProto redirect rejected");
      }
      const reader = response.body?.getReader();
      const chunks = [];
      let size = 0;
      if (reader) {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            size += value.byteLength;
            if (size > 256 * 1024) throw new Error("ATProto response too large");
            chunks.push(value);
          }
        } finally {
          await reader.cancel().catch(() => {});
          reader.releaseLock();
        }
      }
      const headers = new Headers(response.headers);
      headers.delete("content-encoding");
      headers.delete("content-length");
      const result = new Response(reader ? Buffer.concat(chunks) : null, {
        status: response.status, statusText: response.statusText, headers,
      });
      Object.defineProperty(result, "url", { value: url.href });
      return result;
    });
  };
}
