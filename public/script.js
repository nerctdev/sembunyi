/* ============================================
   SEMBUNYI — Steganography Engine
   Pure Canvas API pixel-level encode/decode
   ============================================ */

(function () {
  'use strict';

  // ---- DOM refs ----
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => document.querySelectorAll(sel);

  const tabs = $$('.tab');
  const panelEncode = $('#panel-encode');
  const panelDecode = $('#panel-decode');
  const fileEncode = $('#file-input-encode');
  const fileDecode = $('#file-input-decode');
  const canvasEncode = $('#canvas-encode');
  const canvasDecode = $('#canvas-decode');
  const ctxEncode = canvasEncode.getContext('2d');
  const ctxDecode = canvasDecode.getContext('2d');
  const msgInput = $('#message-input');
  const btnEncode = $('#btn-encode');
  const btnDecode = $('#btn-decode');
  const btnDownload = $('#btn-download');
  const capacityVal = $('#capacity-value');
  const logOutput = $('#log-output');
  const resultArea = $('#result-area');
  const resultContent = $('#result-content');

  // ---- State ----
  let encodedImageData = null; // for download after encode
  let currentEncodeFile = null;
  let currentDecodeFile = null;

  // ---- Log ----
  function log(msg, type) {
    type = type || 'info';
    const entry = document.createElement('div');
    entry.className = 'log-entry log-' + type;
    var prefix = '';
    if (type === 'success') prefix = '✓ ';
    else if (type === 'error') prefix = '✗ ';
    else if (type === 'warning') prefix = '⚠ ';
    else if (type === 'info') prefix = '>';
    entry.textContent = prefix + msg;
    logOutput.appendChild(entry);
    logOutput.scrollTop = logOutput.scrollHeight;
  }

  // ---- Tab switching ----
  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var target = tab.getAttribute('data-tab');
      tabs.forEach(function (t) {
        t.classList.remove('tab-active');
        t.setAttribute('aria-selected', 'false');
      });
      tab.classList.add('tab-active');
      tab.setAttribute('aria-selected', 'true');

      if (target === 'encode') {
        panelEncode.classList.add('panel-active');
        panelDecode.classList.remove('panel-active');
      } else {
        panelDecode.classList.add('panel-active');
        panelEncode.classList.remove('panel-active');
      }
    });
  });

  // ---- Canvas pulse ----
  function pulseCanvas(canvas, cls) {
    canvas.classList.add(cls);
    // also add loaded class if not already
    canvas.classList.add('canvas-loaded');
    setTimeout(function () { canvas.classList.remove(cls); }, 1500);
  }

  // ---- Load image onto canvas ----
  function loadImageToCanvas(file, canvas, ctx, cb) {
    var reader = new FileReader();
    reader.onload = function (e) {
      var img = new Image();
      img.onload = function () {
        // Scale canvas to image dimensions, cap at 800px wide for display
        var dispW = Math.min(img.width, 800);
        var dispH = Math.round(img.height * (dispW / img.width));
        canvas.width = img.width;
        canvas.height = img.height;
        canvas.style.aspectRatio = img.width + '/' + img.height;
        ctx.drawImage(img, 0, 0);
        canvas.classList.add('canvas-loaded');
        cb(null, img);
      };
      img.onerror = function () {
        cb(new Error('Failed to decode image'));
      };
      img.src = e.target.result;
    };
    reader.onerror = function () {
      cb(new Error('Failed to read file'));
    };
    reader.readAsDataURL(file);
  }

  // ---- Get ImageData from canvas ----
  function getImageData(canvas, ctx) {
    return ctx.getImageData(0, 0, canvas.width, canvas.height);
  }

  // ============================================
  //  STEGANOGRAPHY CORE
  // ============================================

  var STEG = {
    /**
     * Encode message into ImageData by modifying LSBs of R, G, B channels.
     * Message format: [4-byte big-endian length][payload bytes][0x00 null]
     */
    encode: function (imageData, message) {
      var data = imageData.data;
      var pixels = data.length / 4;
      var encoder = new TextEncoder();
      var msgBytes = encoder.encode(message);
      var totalLen = 4 + msgBytes.length + 1;
      var totalBits = totalLen * 8;
      var maxBits = pixels * 3;

      if (totalBits > maxBits) {
        throw new Error('Message exceeds capacity');
      }

      var buf = new Uint8Array(totalLen);
      var view = new DataView(buf.buffer);
      view.setUint32(0, msgBytes.length, false); // big-endian
      buf.set(msgBytes, 4);
      buf[totalLen - 1] = 0;

      var bitIdx = 0;
      for (var i = 0; i < pixels && bitIdx < totalBits; i++) {
        var idx = i * 4;
        for (var ch = 0; ch < 3 && bitIdx < totalBits; ch++) {
          var byteIdx = bitIdx >>> 3;       // Math.floor(bitIdx / 8)
          var bitOffset = 7 - (bitIdx & 7); // MSB first
          var bit = (buf[byteIdx] >>> bitOffset) & 1;
          data[idx + ch] = (data[idx + ch] & 0xFE) | bit;
          bitIdx++;
        }
      }

      return imageData;
    },

    /**
     * Decode hidden message from ImageData.
     * Reads LSBs, reconstructs bytes, validates null terminator.
     */
    decode: function (imageData) {
      var data = imageData.data;
      var pixels = data.length / 4;
      var maxBits = pixels * 3;
      var maxBytes = maxBits >>> 3; // Math.floor(maxBits / 8)

      // Extract LSB bits into array
      var bits = new Array(pixels * 3);
      for (var i = 0; i < pixels; i++) {
        var idx = i * 4;
        bits[i * 3] = data[idx] & 1;
        bits[i * 3 + 1] = data[idx + 1] & 1;
        bits[i * 3 + 2] = data[idx + 2] & 1;
      }

      // Convert bits to bytes (MSB first)
      var bytes = new Uint8Array(maxBytes);
      for (var bi = 0; bi < maxBytes; bi++) {
        var byteVal = 0;
        for (var b = 0; b < 8; b++) {
          var bitPos = bi * 8 + b;
          if (bitPos >= bits.length) break;
          byteVal = (byteVal << 1) | (bits[bitPos] & 1);
        }
        bytes[bi] = byteVal;
      }

      // Read length header (4 bytes, big-endian)
      if (bytes.length < 4) return null;
      var length = (bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3];
      if (length <= 0 || length > maxBytes - 5) return null;

      // Extract message bytes
      var msgBytes = [];
      for (var mi = 0; mi < length; mi++) {
        var idx = 4 + mi;
        if (idx >= bytes.length) break;
        if (bytes[idx] === 0) break;
        msgBytes.push(bytes[idx]);
      }

      if (msgBytes.length === 0) return null;

      // Verify null terminator
      var nullIdx = 4 + msgBytes.length;
      if (nullIdx >= bytes.length || bytes[nullIdx] !== 0) return null;

      var decoder = new TextDecoder();
      return decoder.decode(new Uint8Array(msgBytes));
    }
  };

  // ============================================
  //  ENCODE FLOW
  // ============================================

  fileEncode.addEventListener('change', function (e) {
    var file = e.target.files[0];
    if (!file) return;
    currentEncodeFile = file;

    if (file.type !== 'image/png' && !file.name.toLowerCase().endsWith('.png')) {
      log('Unsupported format. Use PNG images only.', 'error');
      return;
    }

    log('Loading image: ' + file.name + ' (' + (file.size / 1024).toFixed(1) + ' KB)...');
    msgInput.disabled = true;
    btnEncode.disabled = true;
    btnDownload.disabled = true;
    encodedImageData = null;
    capacityVal.textContent = '--';

    loadImageToCanvas(file, canvasEncode, ctxEncode, function (err, img) {
      if (err) {
        log(err.message, 'error');
        return;
      }

      log('Image loaded: ' + img.width + 'x' + img.height, 'success');

      var capacity = Math.floor((img.width * img.height * 3) / 8) - 5;
      capacityVal.textContent = capacity > 0 ? capacity : 0;

      msgInput.disabled = false;
      msgInput.value = '';
      btnEncode.disabled = false;
      pulseCanvas(canvasEncode, 'canvas-loaded');
    });
  });

  btnEncode.addEventListener('click', function () {
    if (btnEncode.disabled) return;
    var msg = msgInput.value;
    if (!msg) {
      log('No message to encode. Type a secret message first.', 'warning');
      return;
    }

    var imageData = getImageData(canvasEncode, ctxEncode);
    var capacity = Math.floor((canvasEncode.width * canvasEncode.height * 3) / 8) - 5;

    if (msg.length > capacity) {
      log('Message too long! Capacity: ' + capacity + ' chars, message: ' + msg.length + ' chars.', 'error');
      return;
    }

    log('Encoding ' + msg.length + ' bytes...');

    try {
      STEG.encode(imageData, msg);
      ctxEncode.putImageData(imageData, 0, 0);
      encodedImageData = imageData;
      btnDownload.disabled = false;
      pulseCanvas(canvasEncode, 'canvas-encoding');
      log('Message hidden successfully.', 'success');
    } catch (ex) {
      log('Encode failed: ' + ex.message, 'error');
    }
  });

  btnDownload.addEventListener('click', function () {
    if (btnDownload.disabled) return;
    canvasEncode.toBlob(function (blob) {
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      var baseName = currentEncodeFile
        ? currentEncodeFile.name.replace(/\.png$/i, '')
        : 'encoded';
      a.download = baseName + '-encoded.png';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      log('Encoded image downloaded.', 'success');
    }, 'image/png');
  });

  // ============================================
  //  DECODE FLOW
  // ============================================

  fileDecode.addEventListener('change', function (e) {
    var file = e.target.files[0];
    if (!file) return;
    currentDecodeFile = file;

    if (file.type !== 'image/png' && !file.name.toLowerCase().endsWith('.png')) {
      log('Unsupported format. Use PNG images only.', 'error');
      return;
    }

    log('Loading image: ' + file.name + ' (' + (file.size / 1024).toFixed(1) + ' KB)...');
    btnDecode.disabled = true;
    resultArea.hidden = true;
    resultContent.textContent = '';
    resultContent.className = 'result-content';

    loadImageToCanvas(file, canvasDecode, ctxDecode, function (err, img) {
      if (err) {
        log(err.message, 'error');
        return;
      }
      log('Image loaded: ' + img.width + 'x' + img.height, 'success');
      btnDecode.disabled = false;
      canvasDecode.classList.add('canvas-loaded');
    });
  });

  btnDecode.addEventListener('click', function () {
    if (btnDecode.disabled) return;

    var imageData = getImageData(canvasDecode, ctxDecode);
    log('Decoding...');

    try {
      var result = STEG.decode(imageData);
      resultArea.hidden = false;
      resultContent.textContent = '';
      resultContent.className = 'result-content';

      if (result !== null && result.length > 0) {
        log('Decoding complete. Message found.', 'success');
        pulseCanvas(canvasDecode, 'canvas-decoding');

        // Typewriter reveal
        resultContent.innerHTML = '';
        var chars = result.split('');
        for (var ci = 0; ci < chars.length; ci++) {
          var span = document.createElement('span');
          span.className = 'char';
          span.style.animationDelay = (ci * 20) + 'ms';
          span.textContent = chars[ci];
          resultContent.appendChild(span);
        }
        // Blink cursor
        resultContent.classList.add('cursor-blink');
      } else {
        log('No hidden message detected.', 'warning');
        resultContent.textContent = 'NO HIDDEN MESSAGE DETECTED';
        resultContent.classList.add('result-fail');
      }
    } catch (ex) {
      log('Decode failed: ' + ex.message, 'error');
      resultArea.hidden = false;
      resultContent.textContent = 'DECODE ERROR: ' + ex.message;
      resultContent.classList.add('result-fail');
    }
  });

  // ---- Init log ----
  log('System initialized. Awaiting input.');

})();
