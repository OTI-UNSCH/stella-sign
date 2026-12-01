// Minimal stella-sign client for browsers and Node >= 18 (fetch + FormData). No dependencies.
//
//   const agent = new StellaSign("http://127.0.0.1:8790");          // browser → local agent
//   const server = new StellaSign(url, { apiKey });                 // backend → server (never in a browser)

export class StellaSignError extends Error {
  constructor(problem, status) {
    super(problem?.detail || `HTTP ${status}`);
    this.name = "StellaSignError";
    this.type = problem?.type || "http_error";
    this.status = status;
    this.traceId = problem?.trace_id || "";
  }
}

export class StellaSign {
  /** @param {string} baseUrl @param {{apiKey?: string, timeoutMs?: number}} [opts] */
  constructor(baseUrl, opts = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 300_000;
  }

  async #fetch(path, init = {}) {
    const headers = new Headers(init.headers);
    if (this.apiKey) headers.set("Authorization", `Bearer ${this.apiKey}`);
    const res = await fetch(this.baseUrl + path, {
      ...init,
      headers,
      signal: init.signal ?? AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      const problem = await res.json().catch(() => null);
      throw new StellaSignError(problem, res.status);
    }
    return res;
  }

  /** true when the agent/server answers (use it to tell the user to start the agent). */
  async available() {
    try {
      await this.#fetch("/health", { signal: AbortSignal.timeout(1500) });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Agent state for this page: "ready", "origin_not_allowed" (it runs, but this site is not in
   * allowed_origins) or "not_running" (not installed, stopped, or the browser blocked the local
   * network request).
   */
  async status() {
    if (await this.available()) return "ready";
    try {
      // An opaque response still proves something listens there.
      await fetch(this.baseUrl + "/health", { mode: "no-cors", signal: AbortSignal.timeout(1500) });
      return "origin_not_allowed";
    } catch {
      return "not_running";
    }
  }

  /**
   * Installer link for the visitor's OS, or null (phones, unknown OS).
   * @param {string} downloads public URL of the downloads bucket (https://agent.stella.org.pe)
   */
  static installerUrl(downloads, userAgent = globalThis.navigator?.userAgent ?? "") {
    const file = /Windows/i.test(userAgent)
      ? "windows-x64-setup.exe"
      : /Android|iPhone|iPad/i.test(userAgent)
        ? null
        : /Macintosh|Mac OS X/i.test(userAgent)
          ? "macos-universal.pkg"
          : /Linux/i.test(userAgent)
            ? "linux-x64.tar.gz"
            : null;
    return file && `${downloads.replace(/\/+$/, "")}/stella-sign-agent/latest/stella-sign-agent-${file}`;
  }

  /** Fonts for the stamp: [{id, name, bold, default}]. */
  async fonts() {
    return (await this.#fetch("/v1/fonts")).json();
  }

  async info() {
    return (await this.#fetch("/v1/info")).json();
  }

  /**
   * Certificates the caller may use. The array also has `notices`: messages for the user about a
   * card that is in the reader but cannot be used (e.g. a DNIe 3.0 that needs PACE); usually empty.
   * @param {string} [can] DNI or CAN to pick the DNIe (agent).
   */
  async certificates(can = "") {
    const q = can ? `?can=${encodeURIComponent(can)}` : "";
    const res = await this.#fetch(`/v1/certificates${q}`);
    const certs = await res.json();
    const raw = res.headers.get("X-Certificate-Notice");
    certs.notices = raw ? raw.split(",").map((n) => decodeURIComponent(n.trim())) : [];
    return certs;
  }

  /**
   * Signs a PDF. Returns the signed PDF as a Blob plus its metadata.
   * @param {Blob|File} pdf
   * @param {object} [options] SignOptions (certificate, pin, placements, reason, role, font, font_size, logo, watermark, timestamp)
   * @param {{filename?: string, logo?: Blob}} [extra]
   */
  async sign(pdf, options = {}, extra = {}) {
    const form = new FormData();
    form.append("document", pdf, extra.filename ?? pdf.name ?? "documento.pdf");
    form.append("options", JSON.stringify(options));
    if (extra.logo) form.append("logo", extra.logo, "logo.png");
    const res = await this.#fetch("/v1/sign", { method: "POST", body: form });
    const h = res.headers;
    const cd = h.get("content-disposition") || "";
    const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(cd)?.[1];
    const name = utf8 ? decodeURIComponent(utf8) : /filename="([^"]+)"/.exec(cd)?.[1];
    return {
      blob: await res.blob(),
      filename: name ?? "documento[F].pdf",
      level: h.get("x-signature-level"),
      sha256: h.get("x-document-sha256"),
      pages: (h.get("x-signed-pages") || "").split(",").filter(Boolean).map(Number),
      watermarked: h.get("x-watermarked") === "true",
      traceId: h.get("x-trace-id"),
    };
  }

  /**
   * Signs several PDFs with the same certificate and options (one PIN / one confirmation on the agent).
   * Returns {signed, failed, documents: [{filename, status, signed_filename, sha256, level, pages,
   * blob?, error?}]}. Documents that fail come with `error` and the rest are still signed.
   * @param {(Blob|File)[]} pdfs
   * @param {object} [options] same as sign()
   * @param {{logo?: Blob}} [extra]
   */
  async signBatch(pdfs, options = {}, extra = {}) {
    const form = new FormData();
    pdfs.forEach((pdf, i) => form.append("documents", pdf, pdf.name ?? `documento-${i + 1}.pdf`));
    form.append("options", JSON.stringify(options));
    if (extra.logo) form.append("logo", extra.logo, "logo.png");
    const res = await this.#fetch("/v1/sign/batch", {
      method: "POST",
      body: form,
      headers: { Accept: "application/json" },
    });
    const out = await res.json();
    for (const d of out.documents) {
      if (d.document) {
        const bin = Uint8Array.from(atob(d.document), (c) => c.charCodeAt(0));
        d.blob = new Blob([bin], { type: "application/pdf" });
        delete d.document;
      }
    }
    return out;
  }

  /** @param {Blob|File} pdf */
  async validate(pdf) {
    const form = new FormData();
    form.append("document", pdf, pdf.name ?? "documento.pdf");
    return (await this.#fetch("/v1/validate", { method: "POST", body: form })).json();
  }
}
