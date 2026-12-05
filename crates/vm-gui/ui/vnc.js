/**
 * Minimal embedded RFB 3.8 (VNC) client over WebSocket for CAwere Console Tab.
 * Supports Raw & CopyRect encodings, 32-bit TrueColor, mouse/keyboard input,
 * and Ctrl+Alt mouse/focus release.
 */
export class EmbeddedVncClient {
  constructor(canvas, onStatus, onRelease) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.onStatus = onStatus || (() => {});
    this.onRelease = onRelease || (() => {});
    this.ws = null;
    this.buf = new Uint8Array(0);
    this.phase = "version";
    this.width = 0;
    this.height = 0;
    this.pendingRects = 0;
    this.buttonMask = 0;
    this.boundKeyDown = (e) => this.handleKey(e, true);
    this.boundKeyUp = (e) => this.handleKey(e, false);
    this.boundMouseMove = (e) => this.handleMouse(e);
    this.boundMouseDown = (e) => {
      this.canvas.focus();
      this.buttonMask |= 1 << e.button;
      this.handleMouse(e);
    };
    this.boundMouseUp = (e) => {
      this.buttonMask &= ~(1 << e.button);
      this.handleMouse(e);
    };
  }

  connect(wsUrl) {
    this.disconnect();
    this.phase = "version";
    this.buf = new Uint8Array(0);
    this.onStatus("Connecting to VNC console...");

    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    ws.onopen = () => this.onStatus("WebSocket connected, negotiating RFB 3.8...");
    ws.onclose = () => this.onStatus("Console disconnected");
    ws.onerror = () => this.onStatus("Console connection error");
    ws.onmessage = (ev) => {
      this.appendBytes(new Uint8Array(ev.data));
      this.process();
    };

    this.canvas.addEventListener("keydown", this.boundKeyDown);
    this.canvas.addEventListener("keyup", this.boundKeyUp);
    this.canvas.addEventListener("mousemove", this.boundMouseMove);
    this.canvas.addEventListener("mousedown", this.boundMouseDown);
    this.canvas.addEventListener("mouseup", this.boundMouseUp);
  }

  disconnect() {
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.canvas.removeEventListener("keydown", this.boundKeyDown);
    this.canvas.removeEventListener("keyup", this.boundKeyUp);
    this.canvas.removeEventListener("mousemove", this.boundMouseMove);
    this.canvas.removeEventListener("mousedown", this.boundMouseDown);
    this.canvas.removeEventListener("mouseup", this.boundMouseUp);
  }

  appendBytes(chunk) {
    const next = new Uint8Array(this.buf.length + chunk.length);
    next.set(this.buf, 0);
    next.set(chunk, this.buf.length);
    this.buf = next;
  }

  consume(n) {
    const slice = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return slice;
  }

  sendBytes(bytes) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(bytes);
    }
  }

  process() {
    while (true) {
      if (this.phase === "version") {
        if (this.buf.length < 12) return;
        this.consume(12);
        this.sendBytes(new TextEncoder().encode("RFB 003.008\n"));
        this.phase = "sec_types";
      } else if (this.phase === "sec_types") {
        if (this.buf.length < 1) return;
        const count = this.buf[0];
        if (this.buf.length < 1 + count) return;
        this.consume(1 + count);
        // Select Security Type 1 (None)
        this.sendBytes(new Uint8Array([1]));
        this.phase = "sec_result";
      } else if (this.phase === "sec_result") {
        if (this.buf.length < 4) return;
        this.consume(4);
        // ClientInit: shared-flag = 1
        this.sendBytes(new Uint8Array([1]));
        this.phase = "server_init";
      } else if (this.phase === "server_init") {
        if (this.buf.length < 24) return;
        const dv = new DataView(this.buf.buffer, this.buf.byteOffset, 24);
        const w = dv.getUint16(0);
        const h = dv.getUint16(2);
        const nameLen = dv.getUint32(20);
        if (this.buf.length < 24 + nameLen) return;
        this.consume(24 + nameLen);

        this.width = w;
        this.height = h;
        this.canvas.width = w;
        this.canvas.height = h;
        this.setPixelFormat32bpp();
        this.setEncodings();
        this.requestUpdate(false);
        this.onStatus(`Connected (${w}x${h}) — Press Ctrl+Alt to release input`);
        this.phase = "msg_type";
      } else if (this.phase === "msg_type") {
        if (this.buf.length < 1) return;
        const msgType = this.buf[0];
        if (msgType === 0) {
          if (this.buf.length < 4) return;
          const hdr = this.consume(4);
          this.pendingRects = (hdr[2] << 8) | hdr[3];
          this.phase = this.pendingRects > 0 ? "rect_hdr" : "msg_type";
          if (this.pendingRects === 0) this.requestUpdate(true);
        } else if (msgType === 1) {
          if (this.buf.length < 6) return;
          const hdr = this.buf;
          const nColors = (hdr[4] << 8) | hdr[5];
          if (this.buf.length < 6 + nColors * 6) return;
          this.consume(6 + nColors * 6);
        } else if (msgType === 2) {
          this.consume(1);
        } else if (msgType === 3) {
          if (this.buf.length < 8) return;
          const dv = new DataView(this.buf.buffer, this.buf.byteOffset, 8);
          const len = dv.getUint32(4);
          if (this.buf.length < 8 + len) return;
          this.consume(8 + len);
        } else {
          this.consume(1);
        }
      } else if (this.phase === "rect_hdr") {
        if (this.buf.length < 12) return;
        const dv = new DataView(this.buf.buffer, this.buf.byteOffset, 12);
        this.curRect = {
          x: dv.getUint16(0),
          y: dv.getUint16(2),
          w: dv.getUint16(4),
          h: dv.getUint16(6),
          enc: dv.getInt32(8),
        };
        this.consume(12);
        if (this.curRect.enc === -223) {
          // DesktopSize pseudo-encoding
          this.width = this.curRect.w;
          this.height = this.curRect.h;
          this.canvas.width = this.width;
          this.canvas.height = this.height;
          this.finishRect();
        } else if (this.curRect.enc === 1) {
          this.phase = "rect_copy";
        } else {
          this.phase = "rect_raw";
        }
      } else if (this.phase === "rect_raw") {
        const needed = this.curRect.w * this.curRect.h * 4;
        if (this.buf.length < needed) return;
        const pixels = this.consume(needed);
        if (this.curRect.w > 0 && this.curRect.h > 0) {
          const img = this.ctx.createImageData(this.curRect.w, this.curRect.h);
          for (let i = 0; i < pixels.length; i += 4) {
            img.data[i] = pixels[i + 2];     // R
            img.data[i + 1] = pixels[i + 1]; // G
            img.data[i + 2] = pixels[i];     // B
            img.data[i + 3] = 255;           // A
          }
          this.ctx.putImageData(img, this.curRect.x, this.curRect.y);
        }
        this.finishRect();
      } else if (this.phase === "rect_copy") {
        if (this.buf.length < 4) return;
        const src = this.consume(4);
        const sx = (src[0] << 8) | src[1];
        const sy = (src[2] << 8) | src[3];
        const block = this.ctx.getImageData(sx, sy, this.curRect.w, this.curRect.h);
        this.ctx.putImageData(block, this.curRect.x, this.curRect.y);
        this.finishRect();
      }
    }
  }

  finishRect() {
    this.pendingRects -= 1;
    if (this.pendingRects <= 0) {
      this.phase = "msg_type";
      this.requestUpdate(true);
    } else {
      this.phase = "rect_hdr";
    }
  }

  setPixelFormat32bpp() {
    const out = new Uint8Array(20);
    out[0] = 0; // SetPixelFormat
    out[4] = 32; // bpp
    out[5] = 24; // depth
    out[6] = 0;  // little-endian
    out[7] = 1;  // true-color
    const dv = new DataView(out.buffer);
    dv.setUint16(8, 255);
    dv.setUint16(10, 255);
    dv.setUint16(12, 255);
    out[14] = 16; // red shift
    out[15] = 8;  // green shift
    out[16] = 0;  // blue shift
    this.sendBytes(out);
  }

  setEncodings() {
    const out = new Uint8Array(4 + 3 * 4);
    const dv = new DataView(out.buffer);
    out[0] = 2;
    dv.setUint16(2, 3);
    dv.setInt32(4, 0);    // Raw
    dv.setInt32(8, 1);    // CopyRect
    dv.setInt32(12, -223); // DesktopSize
    this.sendBytes(out);
  }

  requestUpdate(incremental) {
    const out = new Uint8Array(10);
    const dv = new DataView(out.buffer);
    out[0] = 3;
    out[1] = incremental ? 1 : 0;
    dv.setUint16(2, 0);
    dv.setUint16(4, 0);
    dv.setUint16(6, this.width);
    dv.setUint16(8, this.height);
    this.sendBytes(out);
  }

  handleMouse(e) {
    if (!this.width || !this.height) return;
    const rect = this.canvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(this.width - 1, Math.round(((e.clientX - rect.left) / rect.width) * this.width)));
    const y = Math.max(0, Math.min(this.height - 1, Math.round(((e.clientY - rect.top) / rect.height) * this.height)));
    const out = new Uint8Array(6);
    const dv = new DataView(out.buffer);
    out[0] = 5;
    out[1] = this.buttonMask;
    dv.setUint16(2, x);
    dv.setUint16(4, y);
    this.sendBytes(out);
  }

  handleKey(e, down) {
    if (e.ctrlKey && e.altKey && down) {
      this.canvas.blur();
      this.onRelease();
      return;
    }
    e.preventDefault();
    const keysym = domKeyToX11Keysym(e.key);
    if (!keysym) return;
    const out = new Uint8Array(8);
    const dv = new DataView(out.buffer);
    out[0] = 4;
    out[1] = down ? 1 : 0;
    dv.setUint32(4, keysym);
    this.sendBytes(out);
  }
}

function domKeyToX11Keysym(key) {
  const map = {
    Backspace: 0xff08,
    Tab: 0xff09,
    Enter: 0xff0d,
    Escape: 0xff1b,
    Delete: 0xffff,
    Home: 0xff50,
    Left: 0xff51,
    ArrowLeft: 0xff51,
    Up: 0xff52,
    ArrowUp: 0xff52,
    Right: 0xff53,
    ArrowRight: 0xff53,
    Down: 0xff54,
    ArrowDown: 0xff54,
    Shift: 0xffe1,
    Control: 0xffe3,
    Alt: 0xffe9,
    Meta: 0xffe7,
  };
  if (map[key]) return map[key];
  if (key.length === 1) return key.charCodeAt(0);
  return 0;
}
