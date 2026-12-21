export const SOVA_NET_REQ_EVENT = 'SOVA_NET_REQ';

export type NetShieldTransport = 'fetch' | 'xhr' | 'websocket' | 'beacon';

export interface NetShieldRequestDetail {
  url: string;
  body: string;
  transport?: NetShieldTransport;
}

export interface NetShieldInstallHandle {
  uninstall: () => void;
}

export const MAX_INSPECT_BODY_BYTES = 65536;

const installedWindows = new WeakMap<Window, NetShieldInstallHandle>();

function isExtensionUrl(url: string): boolean {
  return url.startsWith('chrome-extension://') || url.startsWith('moz-extension://');
}

function resolveRequestUrl(input: unknown): string {
  if (typeof input === 'string') return input;
  if (input && typeof input === 'object') {
    const candidate = input as { url?: unknown; href?: unknown };
    if (typeof candidate.href === 'string') return candidate.href;
    if (typeof candidate.url === 'string') return candidate.url;
  }
  if (input === null || input === undefined) return '';
  try {
    return String(input);
  } catch {
    return '';
  }
}

export function extractQueryPayload(url: string): string {
  if (!url || typeof url !== 'string') return '';
  const qIndex = url.indexOf('?');
  if (qIndex === -1) return '';
  const hashIndex = url.indexOf('#', qIndex + 1);
  const rawQuery = hashIndex === -1 ? url.slice(qIndex + 1) : url.slice(qIndex + 1, hashIndex);
  if (!rawQuery) return '';
  try {
    return decodeURIComponent(rawQuery.replace(/\+/g, ' '));
  } catch {
    return rawQuery;
  }
}

function combinePayload(bodyPayload: string, url: string): string {
  const queryPayload = extractQueryPayload(url);
  if (!bodyPayload) return queryPayload.slice(0, MAX_INSPECT_BODY_BYTES);
  if (!queryPayload || bodyPayload.includes(queryPayload)) {
    return bodyPayload.slice(0, MAX_INSPECT_BODY_BYTES);
  }
  return `${bodyPayload}\n${queryPayload}`.slice(0, MAX_INSPECT_BODY_BYTES);
}

function decodeBufferSlice(
  view: Uint8Array,
  decoder: TextDecoder | null,
  maxBytes: number
): string {
  if (view.byteLength === 0 || maxBytes <= 0) return '';
  const bounded =
    view.byteLength > maxBytes
      ? view.subarray(0, maxBytes)
      : view;
  try {
    if (decoder) {
      return decoder.decode(bounded);
    }
    if (typeof TextDecoder === 'function') {
      return new TextDecoder('utf-8', { fatal: false }).decode(bounded);
    }
  } catch {
    return '';
  }
  return '';
}

function extractBlobPartsText(
  parts: unknown[],
  blobTextMap: WeakMap<Blob, string>,
  decoder: TextDecoder | null,
  BlobCtor: typeof Blob | undefined
): string {
  const chunks: string[] = [];
  let remaining = MAX_INSPECT_BODY_BYTES;

  for (const part of parts) {
    if (remaining <= 0) break;

    if (typeof part === 'string') {
      const piece = part.length > remaining ? part.slice(0, remaining) : part;
      chunks.push(piece);
      remaining -= piece.length;
    } else if (BlobCtor && part instanceof BlobCtor) {
      const tracked = blobTextMap.get(part);
      if (tracked) {
        const piece = tracked.length > remaining ? tracked.slice(0, remaining) : tracked;
        chunks.push(piece);
        remaining -= piece.length;
      }
    } else if (part instanceof ArrayBuffer) {
      const text = decodeBufferSlice(new Uint8Array(part), decoder, remaining);
      if (text) {
        chunks.push(text);
        remaining -= text.length;
      }
    } else if (ArrayBuffer.isView(part)) {
      const view = new Uint8Array(part.buffer, part.byteOffset, part.byteLength);
      const text = decodeBufferSlice(view, decoder, remaining);
      if (text) {
        chunks.push(text);
        remaining -= text.length;
      }
    }
  }

  return chunks.join('');
}

export function serializeNetShieldPayload(
  body: unknown,
  blobTextMap?: WeakMap<Blob, string>,
  textDecoder?: TextDecoder | null,
  ctors?: {
    FormData?: typeof FormData;
    URLSearchParams?: typeof URLSearchParams;
    Blob?: typeof Blob;
    stringify?: typeof JSON.stringify;
  }
): string {
  if (body === null || body === undefined) return '';

  if (typeof body === 'string') {
    return body.length > MAX_INSPECT_BODY_BYTES ? body.slice(0, MAX_INSPECT_BODY_BYTES) : body;
  }

  const FormDataCtor = ctors?.FormData ?? (typeof FormData === 'function' ? FormData : undefined);
  if (FormDataCtor && body instanceof FormDataCtor) {
    const entries: string[] = [];
    for (const [key, value] of body.entries()) {
      if (typeof value === 'string') {
        entries.push(`${key}=${value}`);
      } else if (blobTextMap && value && typeof value === 'object') {
        const tracked = blobTextMap.get(value as Blob);
        if (tracked) entries.push(`${key}=${tracked}`);
      }
    }
    const joined = entries.join('&');
    return joined.length > MAX_INSPECT_BODY_BYTES ? joined.slice(0, MAX_INSPECT_BODY_BYTES) : joined;
  }

  const URLSearchParamsCtor =
    ctors?.URLSearchParams ?? (typeof URLSearchParams === 'function' ? URLSearchParams : undefined);
  if (URLSearchParamsCtor && body instanceof URLSearchParamsCtor) {
    const serialized = body.toString();
    return serialized.length > MAX_INSPECT_BODY_BYTES
      ? serialized.slice(0, MAX_INSPECT_BODY_BYTES)
      : serialized;
  }

  const BlobCtor = ctors?.Blob ?? (typeof Blob === 'function' ? Blob : undefined);
  if (BlobCtor && body instanceof BlobCtor) {
    const tracked = blobTextMap?.get(body) ?? '';
    return tracked.length > MAX_INSPECT_BODY_BYTES ? tracked.slice(0, MAX_INSPECT_BODY_BYTES) : tracked;
  }

  if (body instanceof ArrayBuffer) {
    return decodeBufferSlice(new Uint8Array(body), textDecoder ?? null, MAX_INSPECT_BODY_BYTES);
  }

  if (ArrayBuffer.isView(body)) {
    const view = new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
    return decodeBufferSlice(view, textDecoder ?? null, MAX_INSPECT_BODY_BYTES);
  }

  if (typeof body === 'object') {
    const stringify = ctors?.stringify ?? JSON.stringify;
    try {
      const json = stringify(body);
      if (typeof json === 'string') {
        return json.length > MAX_INSPECT_BODY_BYTES ? json.slice(0, MAX_INSPECT_BODY_BYTES) : json;
      }
    } catch {
      return '';
    }
  }

  return '';
}

function savePropertyRestorer(target: object, prop: string): () => void {
  const hadOwn = Object.prototype.hasOwnProperty.call(target, prop);
  const descriptor = hadOwn ? Object.getOwnPropertyDescriptor(target, prop) : undefined;
  return () => {
    try {
      if (hadOwn && descriptor) {
        Object.defineProperty(target, prop, descriptor);
      } else {
        delete (target as Record<string, unknown>)[prop];
      }
    } catch {
      // Ignore non-configurable restoration errors in hardened environments.
    }
  };
}

export function installNetShieldMainWorld(targetWindow: Window = window): NetShieldInstallHandle {
  const existing = installedWindows.get(targetWindow);
  if (existing) return existing;

  const restoreCallbacks: Array<() => void> = [];

  // Snapshot native primitives at document_start before page scripts can overwrite them.
  const win = targetWindow as Window & Record<string, any>;
  const NativeCustomEvent: typeof CustomEvent = win.CustomEvent ?? CustomEvent;
  const nativeDispatchEvent: (event: Event) => boolean =
    Object.prototype.hasOwnProperty.call(targetWindow, 'dispatchEvent') &&
    typeof win.dispatchEvent === 'function'
      ? win.dispatchEvent
      : typeof win.EventTarget?.prototype?.dispatchEvent === 'function'
        ? win.EventTarget.prototype.dispatchEvent.bind(targetWindow)
        : win.dispatchEvent.bind(targetWindow);
  const NativeFormData: typeof FormData | undefined =
    typeof win.FormData === 'function' ? win.FormData : undefined;
  const NativeURLSearchParams: typeof URLSearchParams | undefined =
    typeof win.URLSearchParams === 'function' ? win.URLSearchParams : undefined;
  const NativeBlob: typeof Blob | undefined =
    typeof win.Blob === 'function' ? win.Blob : undefined;
  const NativeRequest: typeof Request | undefined =
    typeof win.Request === 'function' ? win.Request : undefined;
  const NativeTextDecoder: typeof TextDecoder | undefined =
    typeof win.TextDecoder === 'function' ? win.TextDecoder : undefined;
  const nativeJsonStringify = JSON.stringify;
  const nativePromiseReject = Promise.reject.bind(Promise);
  const NativeError = Error;

  const textDecoder = NativeTextDecoder ? new NativeTextDecoder('utf-8', { fatal: false }) : null;
  const blobTextMap = new WeakMap<Blob, string>();
  const xhrUrls = new WeakMap<XMLHttpRequest, string>();

  const ctors = {
    FormData: NativeFormData,
    URLSearchParams: NativeURLSearchParams,
    Blob: NativeBlob,
    stringify: nativeJsonStringify,
  };

  const dispatchSovaEvent = (url: string, payload: string, transport: NetShieldTransport): boolean => {
    try {
      if (!url || isExtensionUrl(url) || !payload || payload.length < 5) {
        return true;
      }

      const detail: NetShieldRequestDetail = Object.freeze({
        url,
        body: payload,
        transport,
      });

      const event = new NativeCustomEvent<NetShieldRequestDetail>(SOVA_NET_REQ_EVENT, {
        detail,
        cancelable: true,
      });

      nativeDispatchEvent(event);
      return !event.defaultPrevented;
    } catch {
      return true;
    }
  };

  // 1. Wrap Blob constructor to synchronously track UTF-8 text payloads (for sendBeacon / XHR / WS).
  if (typeof NativeBlob === 'function' && typeof Proxy === 'function') {
    try {
      const restoreBlob = savePropertyRestorer(targetWindow, 'Blob');
      const BlobProxy = new Proxy(NativeBlob, {
        construct(Target, args, newTarget) {
          const blob = Reflect.construct(Target, args, newTarget) as Blob;
          try {
            const parts = args?.[0];
            if (Array.isArray(parts)) {
              const extracted = extractBlobPartsText(parts, blobTextMap, textDecoder, NativeBlob);
              if (extracted) {
                blobTextMap.set(blob, extracted);
              }
            }
          } catch {
            // Never break Blob construction.
          }
          return blob;
        },
      });
      win.Blob = BlobProxy;
      restoreCallbacks.push(restoreBlob);
    } catch {
      // Ignore if window.Blob is non-writable.
    }
  }

  // 2. Intercept window.fetch (string | URL | Request, Blob, FormData, URLSearchParams, query string).
  if (typeof win.fetch === 'function') {
    const restoreFetch = savePropertyRestorer(targetWindow, 'fetch');
    const originalFetch: typeof fetch = win.fetch;

    win.fetch = async function (this: unknown, ...args: Parameters<typeof fetch>) {
      try {
        const input = args[0];
        const options = args[1] || {};
        const url = resolveRequestUrl(input);

        if (url && !isExtensionUrl(url)) {
          let bodyPayload = '';
          const explicitBody = options.body;

          if (explicitBody !== undefined && explicitBody !== null) {
            if (NativeBlob && explicitBody instanceof NativeBlob) {
              const tracked = blobTextMap.get(explicitBody);
              if (tracked !== undefined) {
                bodyPayload = tracked.slice(0, MAX_INSPECT_BODY_BYTES);
              } else if (
                explicitBody.size <= MAX_INSPECT_BODY_BYTES &&
                typeof explicitBody.text === 'function'
              ) {
                try {
                  bodyPayload = (await explicitBody.text()).slice(0, MAX_INSPECT_BODY_BYTES);
                } catch {
                  bodyPayload = '';
                }
              }
            } else {
              bodyPayload = serializeNetShieldPayload(explicitBody, blobTextMap, textDecoder, ctors);
            }
          } else if (input && typeof input === 'object') {
            const maybeReq = input as Request;
            const isRequestObj =
              (NativeRequest && input instanceof NativeRequest) ||
              (typeof maybeReq.clone === 'function' && maybeReq.body !== null && maybeReq.body !== undefined);
            if (isRequestObj) {
              try {
                const clonedText = await maybeReq.clone().text();
                if (clonedText) {
                  bodyPayload = clonedText.slice(0, MAX_INSPECT_BODY_BYTES);
                }
              } catch {
                // Ignore already-used or unreadable Request bodies.
              }
            }
          }

          const payload = bodyPayload || extractQueryPayload(url).slice(0, MAX_INSPECT_BODY_BYTES);
          if (payload) {
            const allowed = dispatchSovaEvent(url, payload, 'fetch');
            if (!allowed) {
              return nativePromiseReject(
                new NativeError('S.O.V.A.: Network request blocked due to stealth data exfiltration.')
              );
            }
          }
        }
      } catch {
        // Fail open on unexpected wrapper inspection errors rather than breaking legitimate fetch.
      }

      return originalFetch.apply(this as Window, args);
    };

    restoreCallbacks.push(restoreFetch);
  }

  // 3. Intercept XMLHttpRequest.prototype.{open, send} using closure-private WeakMap for URLs.
  const XhrProto = win.XMLHttpRequest?.prototype;
  if (XhrProto && typeof XhrProto.open === 'function' && typeof XhrProto.send === 'function') {
    const restoreXhrOpen = savePropertyRestorer(XhrProto, 'open');
    const restoreXhrSend = savePropertyRestorer(XhrProto, 'send');
    const originalXhrOpen = XhrProto.open;
    const originalXhrSend = XhrProto.send;

    XhrProto.open = function (this: XMLHttpRequest, method: string, url: string | URL, ...rest: any[]) {
      xhrUrls.set(this, resolveRequestUrl(url));
      return originalXhrOpen.apply(this, [method, url, ...rest] as Parameters<XMLHttpRequest['open']>);
    };

    XhrProto.send = function (this: XMLHttpRequest, body?: Document | XMLHttpRequestBodyInit | null) {
      const url = xhrUrls.get(this) || '';
      if (url && !isExtensionUrl(url)) {
        const bodyPayload = serializeNetShieldPayload(body, blobTextMap, textDecoder, ctors);
        const payload = bodyPayload || extractQueryPayload(url).slice(0, MAX_INSPECT_BODY_BYTES);
        if (payload) {
          const allowed = dispatchSovaEvent(url, payload, 'xhr');
          if (!allowed) {
            try {
              this.abort();
            } catch {
              // Ignore abort errors on unsent XHR.
            }
            throw new NativeError('S.O.V.A.: XHR blocked due to stealth data exfiltration.');
          }
        }
      }
      return originalXhrSend.apply(this, arguments as unknown as Parameters<XMLHttpRequest['send']>);
    };

    restoreCallbacks.push(restoreXhrSend, restoreXhrOpen);
  }

  // 4. Intercept WebSocket.prototype.send.
  const WsProto = win.WebSocket?.prototype;
  if (WsProto && typeof WsProto.send === 'function') {
    const restoreWsSend = savePropertyRestorer(WsProto, 'send');
    const originalWsSend = WsProto.send;

    WsProto.send = function (this: WebSocket, data: string | ArrayBufferLike | Blob | ArrayBufferView) {
      const url = typeof this.url === 'string' ? this.url : '';
      if (url && !isExtensionUrl(url) && data !== undefined && data !== null) {
        const payload = serializeNetShieldPayload(data, blobTextMap, textDecoder, ctors);
        if (payload) {
          const allowed = dispatchSovaEvent(url, payload, 'websocket');
          if (!allowed) {
            throw new NativeError('S.O.V.A.: WebSocket message blocked due to stealth data exfiltration.');
          }
        }
      }
      return originalWsSend.apply(this, arguments as unknown as Parameters<WebSocket['send']>);
    };

    restoreCallbacks.push(restoreWsSend);
  }

  // 5. Intercept navigator.sendBeacon (both prototype and own instance property without double-dispatch).
  const wrapSendBeacon = (originalSendBeacon: Navigator['sendBeacon']): Navigator['sendBeacon'] => {
    return function (this: Navigator, url: string | URL, data?: BodyInit | null): boolean {
      const resolvedUrl = resolveRequestUrl(url);
      if (resolvedUrl && !isExtensionUrl(resolvedUrl)) {
        const bodyPayload = serializeNetShieldPayload(data, blobTextMap, textDecoder, ctors);
        const payload = combinePayload(bodyPayload, resolvedUrl);
        if (payload) {
          const allowed = dispatchSovaEvent(resolvedUrl, payload, 'beacon');
          if (!allowed) {
            return false;
          }
        }
      }
      return originalSendBeacon.apply(this, arguments as unknown as Parameters<Navigator['sendBeacon']>);
    };
  };

  let patchedBeaconPrototype = false;
  const NavProto = win.Navigator?.prototype;
  if (NavProto && typeof NavProto.sendBeacon === 'function') {
    const restoreNavProtoBeacon = savePropertyRestorer(NavProto, 'sendBeacon');
    NavProto.sendBeacon = wrapSendBeacon(NavProto.sendBeacon);
    restoreCallbacks.push(restoreNavProtoBeacon);
    patchedBeaconPrototype = true;
  }

  const navInstance = win.navigator;
  if (
    navInstance &&
    typeof navInstance.sendBeacon === 'function' &&
    (!patchedBeaconPrototype || Object.prototype.hasOwnProperty.call(navInstance, 'sendBeacon'))
  ) {
    const restoreNavBeacon = savePropertyRestorer(navInstance, 'sendBeacon');
    navInstance.sendBeacon = wrapSendBeacon(navInstance.sendBeacon);
    restoreCallbacks.push(restoreNavBeacon);
  }

  const handle: NetShieldInstallHandle = {
    uninstall: () => {
      for (let i = restoreCallbacks.length - 1; i >= 0; i--) {
        restoreCallbacks[i]();
      }
      installedWindows.delete(targetWindow);
    },
  };

  installedWindows.set(targetWindow, handle);
  return handle;
}
