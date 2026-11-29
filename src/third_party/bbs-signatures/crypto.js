/*!
 * Copyright (c) 2019-2024 Digital Bazaar, Inc. All rights reserved.
 * Sentient modification (the only change to upstream 3.1.0): use the platform CSPRNG through
 * @noble/hashes (globalThis.crypto.getRandomValues in browsers, Deno, Node and React Native with the
 * app's native getRandomValues), instead of `node:crypto`, so one file serves every runtime.
 */
import {randomBytes} from '@noble/hashes/utils.js';
export const webcrypto = {
  getRandomValues(array) {
    array.set(randomBytes(array.length));
    return array;
  }
};
