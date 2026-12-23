"use strict";

// 原生错误只有 napi Status（如 GenericFailure）；这里按 reason 前缀补上稳定的
// `err.code`，与 Rust/Python 的 UserRejected / NotFound / InvalidArgument 对齐。
const native = require("./index.js");
const NativeDidSdk = native.DidSdk;
const NativeHostRuntime = native.HostRuntime;
const NativeTrustAnchorStore = native.TrustAnchorStore;

const CONFIG_OVERRIDE_KEYS = new Set([
  "vcStoragePath",
  "keyVaultPath",
  "keyVaultScheme",
  "keyVaultPassword",
  "keyVaultPasswordFile",
]);

function codedError(code, message) {
  const error = new TypeError(`${code}: ${message}`);
  error.code = code;
  return error;
}

function normalize(error) {
  if (!error || typeof error !== "object") return error;
  try {
    const message = String(error.message || "");
    const prefixes = [
      "UserRejected",
      "ConfirmationUnavailable",
      "NotFound",
      "InvalidArgument",
      "SigningFailed",
      "InvalidPassword",
      "InvalidKeyFormat",
      "DecryptionFailed",
      "KeystoreLocked",
      "DisclosureHashMismatch",
      "DisclosureDuplicate",
      "DisclosureAmbiguous",
      "DisclosureMissing",
      "SdAlgUnsupported",
      "DidSdkError",
    ];
    for (const prefix of prefixes) {
      if (message.startsWith(`${prefix}:`)) {
        error.code = prefix;
        break;
      }
    }
  } catch {
    // Preserve the original error if its message/code cannot be inspected.
  }
  return error;
}

function wrap(fn) {
  return function wrapped(...args) {
    try {
      const result = fn.apply(this, args);
      if (result && typeof result.then === "function") {
        return result.catch((error) => {
          throw normalize(error);
        });
      }
      return result;
    } catch (error) {
      throw normalize(error);
    }
  };
}

function validateConfigOverrides(overrides) {
  if (overrides === undefined || overrides === null) return;
  if (typeof overrides !== "object" || Array.isArray(overrides)) {
    throw codedError("InvalidArgument", "DidSdk overrides must be an object");
  }
  for (const key of Object.keys(overrides)) {
    if (!CONFIG_OVERRIDE_KEYS.has(key)) {
      throw codedError("InvalidArgument", `unknown DidSdk override: ${key}`);
    }
  }
}

const MAX_REASON_LENGTH = 512;

function errorMessage(error) {
  try {
    if (error && typeof error.message === "string") {
      return error.message.slice(0, MAX_REASON_LENGTH);
    }
    return String(error).slice(0, MAX_REASON_LENGTH);
  } catch {
    return "unknown error";
  }
}

function handlerFailure(reason) {
  return {
    approved: false,
    reason: String(reason).slice(0, MAX_REASON_LENGTH),
    // Internal marker: native code turns this into SigningFailed rather than
    // UserRejected, matching the Python binding's handler-error semantics.
    handler_error: true,
  };
}

function normalizeDecision(callback, event) {
  let result;
  try {
    result = callback(event);
  } catch (error) {
    return handlerFailure(`request handler threw: ${errorMessage(error)}`);
  }

  try {
    if (
      result !== null &&
      (typeof result === "object" || typeof result === "function") &&
      typeof result.then === "function"
    ) {
      // Async UI handlers are not supported. Attach a rejection handler so the
      // escaped Promise cannot become an unhandled rejection, then fail closed.
      try {
        result.then(undefined, () => {});
      } catch {
        // Ignore exotic thenables; the decision below is still a rejection.
      }
      return handlerFailure(
        "request handler must be synchronous; Promise is not supported"
      );
    }
    if (result === true) return { approved: true };
    if (result === false) return { approved: false };
    if (result !== null && typeof result === "object" && !Array.isArray(result)) {
      // Copy only the JSON-safe fields the native bridge understands.
      const approved = result.approved;
      if (typeof approved !== "boolean") {
        return handlerFailure(
          "request handler object must contain an 'approved' boolean"
        );
      }
      const reason = result.reason;
      if (reason === undefined || reason === null) {
        return { approved };
      }
      if (typeof reason === "string") {
        return {
          approved,
          reason: reason.slice(0, MAX_REASON_LENGTH),
        };
      }
      return handlerFailure("request handler 'reason' must be a string");
    }
    return handlerFailure(
      "request handler must return a boolean or { approved: boolean, reason?: string }"
    );
  } catch (error) {
    return handlerFailure(
      `request handler returned an invalid decision: ${errorMessage(error)}`
    );
  }
}

function createSafeRequestHandler(callback) {
  if (typeof callback !== "function") {
    throw codedError("InvalidArgument", "request handler must be a function");
  }
  return function safeRequestHandler(event) {
    return normalizeDecision(callback, event);
  };
}

for (const name of Object.getOwnPropertyNames(NativeDidSdk.prototype)) {
  if (name === "constructor" || name === "setRequestHandler") continue;
  const descriptor = Object.getOwnPropertyDescriptor(NativeDidSdk.prototype, name);
  if (descriptor && typeof descriptor.value === "function") {
    NativeDidSdk.prototype[name] = wrap(descriptor.value);
  }
}

const wrappedNativeSetRequestHandler = wrap(NativeDidSdk.prototype.setRequestHandler);
NativeDidSdk.prototype.setRequestHandler = function setRequestHandler(callback) {
  let safeCallback;
  try {
    safeCallback = createSafeRequestHandler(callback);
  } catch (error) {
    throw normalize(error);
  }
  return wrappedNativeSetRequestHandler.call(this, safeCallback);
};

// Proxy a lightweight facade rather than the native class itself: native
// static methods are non-configurable, so a Proxy whose target is the native
// class cannot legally return wrapped static methods. The facade keeps the
// native prototype, constructor identity, `instanceof`, and subclassing.
function DidSdkFacade() {
  throw new TypeError("Class constructor DidSdk cannot be invoked without 'new'");
}
DidSdkFacade.prototype = NativeDidSdk.prototype;

const DidSdk = new Proxy(DidSdkFacade, {
  construct(target, args, newTarget) {
    try {
      if (args.length > 0) validateConfigOverrides(args[0]);
      return Reflect.construct(NativeDidSdk, args, newTarget);
    } catch (error) {
      throw normalize(error);
    }
  },
  get(target, property, receiver) {
    if (property === "prototype") return NativeDidSdk.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(NativeDidSdk, property);
    if (descriptor) {
      const value = Reflect.get(NativeDidSdk, property, NativeDidSdk);
      if (typeof value === "function") return wrap(value.bind(NativeDidSdk));
      return value;
    }
    return Reflect.get(target, property, receiver);
  },
});
Object.defineProperty(NativeDidSdk.prototype, "constructor", {
  value: DidSdk,
  configurable: true,
  writable: true,
  enumerable: false,
});

for (const name of Object.getOwnPropertyNames(NativeHostRuntime.prototype)) {
  if (name === "constructor") continue;
  const descriptor = Object.getOwnPropertyDescriptor(NativeHostRuntime.prototype, name);
  if (descriptor && typeof descriptor.value === "function") {
    NativeHostRuntime.prototype[name] = wrap(descriptor.value);
  }
}

function HostRuntimeFacade() {
  throw new TypeError("Class constructor HostRuntime cannot be invoked without 'new'");
}
HostRuntimeFacade.prototype = NativeHostRuntime.prototype;

const HostRuntime = new Proxy(HostRuntimeFacade, {
  construct(target, args, newTarget) {
    return Reflect.construct(NativeHostRuntime, args, newTarget);
  },
  get(target, property, receiver) {
    if (property === "prototype") return NativeHostRuntime.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(NativeHostRuntime, property);
    if (descriptor) {
      const value = Reflect.get(NativeHostRuntime, property, NativeHostRuntime);
      if (typeof value === "function") return wrap(value.bind(NativeHostRuntime));
      return value;
    }
    return Reflect.get(target, property, receiver);
  },
});

Object.defineProperty(NativeHostRuntime.prototype, "constructor", {
  value: HostRuntime,
  configurable: true,
  writable: true,
  enumerable: false,
});

for (const name of Object.getOwnPropertyNames(NativeTrustAnchorStore.prototype)) {
  if (name === "constructor") continue;
  const descriptor = Object.getOwnPropertyDescriptor(NativeTrustAnchorStore.prototype, name);
  if (descriptor && typeof descriptor.value === "function") {
    NativeTrustAnchorStore.prototype[name] = wrap(descriptor.value);
  }
}

module.exports = {
  ...native,
  DidSdk,
  HostRuntime,
  TrustAnchorStore: NativeTrustAnchorStore,
};
