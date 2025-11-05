class AESCipher {
    constructor() {
        this.name = "AES-256-GCM";
        this.keySize = 256;
    }

    async encrypt(plaintext, key) {
        const encoder = new TextEncoder();
        const data = encoder.encode(plaintext);
        
        const cryptoKey = await crypto.subtle.importKey(
            'raw',
            key,
            { name: 'AES-GCM' },
            false,
            ['encrypt']
        );

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: iv },
            cryptoKey,
            data
        );

        return { ciphertext: new Uint8Array(ciphertext), iv };
    }

    async decrypt(ciphertext, key, iv) {
        const cryptoKey = await crypto.subtle.importKey(
            'raw',
            key,
            { name: 'AES-GCM' },
            false,
            ['decrypt']
        );

        const plaintext = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: iv },
            cryptoKey,
            ciphertext
        );

        const decoder = new TextDecoder();
        return decoder.decode(plaintext);
    }
}

// SPECK Implementation (Lightweight Block Cipher)
class SPECKCipher {
    constructor() {
        this.name = "SPECK-128/128";
        this.rounds = 32;
        this.blockSize = 128;
    }

    rotateRight(x, r, n = 64) {
        const rBig = BigInt(r);
        const nBig = BigInt(n);
        return ((x >> rBig) | (x << (nBig - rBig))) & ((1n << nBig) - 1n);
    }

    rotateLeft(x, r, n = 64) {
        const rBig = BigInt(r);
        const nBig = BigInt(n);
        return ((x << rBig) | (x >> (nBig - rBig))) & ((1n << nBig) - 1n);
    }

    expandKey(key) {
        const keySchedule = [];
        let k = [];
        
        // Convert key bytes to 64-bit words
        for (let i = 0; i < 2; i++) {
            k[i] = BigInt(0);
            for (let j = 0; j < 8; j++) {
                k[i] |= BigInt(key[i * 8 + j]) << BigInt(j * 8);
            }
        }

        keySchedule[0] = k[0];
        let l = [k[1]];

        for (let i = 0; i < this.rounds - 1; i++) {
            l[i + 1] = (keySchedule[i] + this.rotateRight(l[i], BigInt(8))) ^ BigInt(i);
            keySchedule[i + 1] = this.rotateLeft(keySchedule[i], BigInt(3)) ^ l[i + 1];
        }

        return keySchedule;
    }

    encryptBlock(block, keySchedule) {
        let x = BigInt(0), y = BigInt(0);
        
        for (let i = 0; i < 8; i++) {
            x |= BigInt(block[i]) << BigInt(i * 8);
            y |= BigInt(block[i + 8]) << BigInt(i * 8);
        }

        for (let i = 0; i < this.rounds; i++) {
            x = (this.rotateRight(x, BigInt(8)) + y) ^ keySchedule[i];
            y = this.rotateLeft(y, BigInt(3)) ^ x;
            x = x & ((1n << 64n) - 1n);
            y = y & ((1n << 64n) - 1n);
        }

        const result = new Uint8Array(16);
        for (let i = 0; i < 8; i++) {
            result[i] = Number((x >> BigInt(i * 8)) & 0xFFn);
            result[i + 8] = Number((y >> BigInt(i * 8)) & 0xFFn);
        }

        return result;
    }

    encrypt(plaintext, key) {
        const encoder = new TextEncoder();
        const data = encoder.encode(plaintext);
        const keySchedule = this.expandKey(key);
        
        const paddedLength = Math.ceil(data.length / 16) * 16;
        const padded = new Uint8Array(paddedLength);
        padded.set(data);
        
        const ciphertext = new Uint8Array(paddedLength);
        
        for (let i = 0; i < paddedLength; i += 16) {
            const block = padded.slice(i, i + 16);
            const encrypted = this.encryptBlock(block, keySchedule);
            ciphertext.set(encrypted, i);
        }

        return ciphertext;
    }
}

// PRESENT Implementation (Ultra-Lightweight Block Cipher)
class PRESENTCipher {
    constructor() {
        this.name = "PRESENT-80";
        this.rounds = 31;
        this.blockSize = 64;
        
        // PRESENT S-box
        this.sBox = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2];
        
        // Permutation table
        this.pLayer = [
            0, 16, 32, 48, 1, 17, 33, 49, 2, 18, 34, 50, 3, 19, 35, 51,
            4, 20, 36, 52, 5, 21, 37, 53, 6, 22, 38, 54, 7, 23, 39, 55,
            8, 24, 40, 56, 9, 25, 41, 57, 10, 26, 42, 58, 11, 27, 43, 59,
            12, 28, 44, 60, 13, 29, 45, 61, 14, 30, 46, 62, 15, 31, 47, 63
        ];
    }

    generateRoundKeys(masterKey) {
        const roundKeys = [];
        let keyState = BigInt(0);
        
        for (let i = 0; i < 10; i++) {
            keyState |= BigInt(masterKey[i]) << BigInt(i * 8);
        }

        for (let i = 0; i < this.rounds + 1; i++) {
            roundKeys[i] = keyState >> 16n;
            
            // Rotate key state
            keyState = ((keyState << 61n) | (keyState >> 19n)) & ((1n << 80n) - 1n);
            
            // Apply S-box to leftmost 4 bits
            const leftNibble = Number(keyState >> 76n);
            keyState = (keyState & ((1n << 76n) - 1n)) | (BigInt(this.sBox[leftNibble]) << 76n);
            
            // XOR round counter
            keyState ^= BigInt(i + 1) << 15n;
        }

        return roundKeys;
    }

    applyPLayer(state) {
        let result = BigInt(0);
        for (let i = 0; i < 64; i++) {
            const iBig = BigInt(i);
            const bit = (state >> iBig) & 1n;
            result |= bit << BigInt(this.pLayer[i]);
        }
        return result;
    }

    encryptBlock(block, roundKeys) {
        let state = BigInt(0);
        for (let i = 0; i < 8; i++) {
            state |= BigInt(block[i]) << BigInt(i * 8);
        }

        for (let round = 0; round < this.rounds; round++) {
            // Add round key
            state ^= roundKeys[round];
            
            // Apply S-box layer
            let temp = BigInt(0);
            for (let i = 0; i < 16; i++) {
                const nibble = Number((state >> BigInt(i * 4)) & 0xFn);
                temp |= BigInt(this.sBox[nibble]) << BigInt(i * 4);
            }
            state = temp;
            
            // Apply P-layer
            state = this.applyPLayer(state);
        }

        // Final round key addition
        state ^= roundKeys[this.rounds];

        const result = new Uint8Array(8);
        for (let i = 0; i < 8; i++) {
            result[i] = Number((state >> BigInt(i * 8)) & 0xFFn);
        }

        return result;
    }

    encrypt(plaintext, key) {
        const encoder = new TextEncoder();
        const data = encoder.encode(plaintext);
        const roundKeys = this.generateRoundKeys(key);
        
        const paddedLength = Math.ceil(data.length / 8) * 8;
        const padded = new Uint8Array(paddedLength);
        padded.set(data);
        
        const ciphertext = new Uint8Array(paddedLength);
        
        for (let i = 0; i < paddedLength; i += 8) {
            const block = padded.slice(i, i + 8);
            const encrypted = this.encryptBlock(block, roundKeys);
            ciphertext.set(encrypted, i);
        }

        return ciphertext;
    }
}

// ChaCha20 Implementation (Stream Cipher)
class ChaCha20Cipher {
    constructor() {
        this.name = "ChaCha20";
        this.rounds = 20;
    }

    quarterRound(state, a, b, c, d) {
        state[a] = (state[a] + state[b]) >>> 0;
        state[d] = this.rotl32(state[d] ^ state[a], 16);
        
        state[c] = (state[c] + state[d]) >>> 0;
        state[b] = this.rotl32(state[b] ^ state[c], 12);
        
        state[a] = (state[a] + state[b]) >>> 0;
        state[d] = this.rotl32(state[d] ^ state[a], 8);
        
        state[c] = (state[c] + state[d]) >>> 0;
        state[b] = this.rotl32(state[b] ^ state[c], 7);
    }

    rotl32(v, n) {
        return ((v << n) | (v >>> (32 - n))) >>> 0;
    }

    chachaBlock(key, nonce, counter) {
        const constants = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
        
        const state = new Uint32Array(16);
        state.set(constants, 0);
        
        for (let i = 0; i < 8; i++) {
            state[4 + i] = (key[i * 4] | (key[i * 4 + 1] << 8) | (key[i * 4 + 2] << 16) | (key[i * 4 + 3] << 24)) >>> 0;
        }
        
        state[12] = counter;
        state[13] = (nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24)) >>> 0;
        state[14] = (nonce[4] | (nonce[5] << 8) | (nonce[6] << 16) | (nonce[7] << 24)) >>> 0;
        state[15] = (nonce[8] | (nonce[9] << 8) | (nonce[10] << 16) | (nonce[11] << 24)) >>> 0;

        const workingState = new Uint32Array(state);

        for (let i = 0; i < 10; i++) {
            this.quarterRound(workingState, 0, 4, 8, 12);
            this.quarterRound(workingState, 1, 5, 9, 13);
            this.quarterRound(workingState, 2, 6, 10, 14);
            this.quarterRound(workingState, 3, 7, 11, 15);
            this.quarterRound(workingState, 0, 5, 10, 15);
            this.quarterRound(workingState, 1, 6, 11, 12);
            this.quarterRound(workingState, 2, 7, 8, 13);
            this.quarterRound(workingState, 3, 4, 9, 14);
        }

        for (let i = 0; i < 16; i++) {
            workingState[i] = (workingState[i] + state[i]) >>> 0;
        }

        const output = new Uint8Array(64);
        for (let i = 0; i < 16; i++) {
            output[i * 4] = workingState[i] & 0xff;
            output[i * 4 + 1] = (workingState[i] >>> 8) & 0xff;
            output[i * 4 + 2] = (workingState[i] >>> 16) & 0xff;
            output[i * 4 + 3] = (workingState[i] >>> 24) & 0xff;
        }

        return output;
    }

    encrypt(plaintext, key) {
        const encoder = new TextEncoder();
        const data = encoder.encode(plaintext);
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        
        const ciphertext = new Uint8Array(data.length);
        let counter = 0;

        for (let i = 0; i < data.length; i += 64) {
            const keyStream = this.chachaBlock(key, nonce, counter++);
            const blockSize = Math.min(64, data.length - i);
            
            for (let j = 0; j < blockSize; j++) {
                ciphertext[i + j] = data[i + j] ^ keyStream[j];
            }
        }

        return { ciphertext, nonce };
    }
}
