import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  ARGON2_LIMITS,
  ID_PATTERN,
  LINK_KEY_BYTES,
  MAX_SECRET_BYTES,
  SALT_BYTES,
  VERIFIER_BYTES,
} from '../shared/constants.ts';
import {
  bytesToB64u,
  computeReadToken,
  constantTimeEqual,
  decodeSecretText,
  decryptVault,
  deriveVaultMaterial,
  parseB64u,
  parseVaultHeader,
  parseWireEnvelope,
  sealSecret,
  vaultContext,
  VaultError,
  type VaultHeader,
} from '../shared/crypto.ts';

const FAST_KDF = { memoryKiB: 19456, iterations: 2, parallelism: 1 };
const PASSPHRASE = 'correct horse battery staple';
const SECRET = 'sk_live_example_51H8s\u00e9\u2713\nline two\twith tabs';

function asVaultError(error: unknown): VaultError {
  expect(error).toBeInstanceOf(VaultError);
  return error as VaultError;
}

async function expectVaultError(
  promise: Promise<unknown>,
  code: VaultError['code'],
): Promise<void> {
  try {
    await promise;
    throw new Error('Expected promise to reject');
  } catch (error) {
    expect(asVaultError(error).code).toBe(code);
  }
}

describe('base64url encoding', () => {
  it('round-trips arbitrary bytes and enforces canonical unpadded base64url', () => {
    const bytes = new Uint8Array(64);
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = (i * 37 + 11) & 0xff;
    const encoded = bytesToB64u(bytes);
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(parseB64u(encoded, bytes.length)).toEqual(bytes);

    expect(() => parseB64u(`${encoded}=`)).toThrow(VaultError);
    expect(() => parseB64u(encoded.replace(/.$/, '+'))).toThrow(VaultError);
    expect(() => parseB64u('')).toThrow(VaultError);
    expect(() => parseB64u('a')).toThrow(VaultError);
    expect(() => parseB64u(encoded, bytes.length + 1)).toThrow(VaultError);

    // One byte 0xff is "_w"; changing the unused trailing bits makes it
    // non-canonical and must be rejected.
    expect(bytesToB64u(new Uint8Array([0xff]))).toBe('_w');
    expect(() => parseB64u('_x')).toThrow(VaultError);
  });
});

describe('sealSecret / deriveVaultMaterial / decryptVault', () => {
  it('round-trips a link-only secret without a passphrase', async () => {
    const id = bytesToB64u(new Uint8Array(Array.from({ length: 16 }, (_, i) => i + 1)));
    const sealed = await sealSecret({ secret: SECRET, id });

    expect(sealed.id).toBe(id);
    expect(ID_PATTERN.test(sealed.id)).toBe(true);
    expect(parseB64u(sealed.key, LINK_KEY_BYTES)).toHaveLength(32);
    expect(sealed.header).toEqual({
      v: 1,
      id,
      mode: 'link',
      salt: sealed.header.salt,
      kdf: null,
    });
    expect(sealed.envelope).toEqual({
      v: 1,
      mode: 'link',
      salt: sealed.header.salt,
      kdf: null,
      iv: sealed.envelope.iv,
      ciphertext: sealed.envelope.ciphertext,
    });
    expect(parseB64u(sealed.header.salt, SALT_BYTES)).toHaveLength(16);

    const material = await deriveVaultMaterial(sealed.header, sealed.key);
    expect(material.verifier).toBe(sealed.verifier);
    expect(parseB64u(material.verifier, VERIFIER_BYTES)).toHaveLength(32);

    const plaintext = await decryptVault(
      sealed.header,
      material.encryptionKey,
      sealed.envelope.iv,
      sealed.envelope.ciphertext,
    );
    expect(decodeSecretText(plaintext)).toBe(SECRET);

    const token = await computeReadToken(sealed.key, sealed.id);
    const tokenHash = createHash('sha256').update(parseB64u(token, 32)).digest();
    expect(bytesToB64u(tokenHash)).toBe(sealed.tokenHash);
    expect(token).not.toBe(sealed.key);
    expect(token).not.toBe(sealed.verifier);
    expect(token).not.toBe(material.verifier);
  });

  it('uses fresh random keys, salts, IVs and IDs for every vault', async () => {
    const a = await sealSecret({ secret: 'same secret' });
    const b = await sealSecret({ secret: 'same secret' });
    expect(a.id).not.toBe(b.id);
    expect(a.key).not.toBe(b.key);
    expect(a.header.salt).not.toBe(b.header.salt);
    expect(a.envelope.iv).not.toBe(b.envelope.iv);
    expect(a.envelope.ciphertext).not.toBe(b.envelope.ciphertext);
    expect(a.verifier).not.toBe(b.verifier);
    expect(a.tokenHash).not.toBe(b.tokenHash);
  });

  it('round-trips a passphrase-protected secret and mixes link key + passphrase', async () => {
    const sealed = await sealSecret({ secret: SECRET, passphrase: PASSPHRASE, kdf: FAST_KDF });
    expect(sealed.header.mode).toBe('passphrase');
    expect(sealed.header.kdf).toEqual({ name: 'argon2id', ...FAST_KDF });

    const material = await deriveVaultMaterial(sealed.header, sealed.key, PASSPHRASE);
    expect(material.verifier).toBe(sealed.verifier);
    const plaintext = await decryptVault(
      sealed.header,
      material.encryptionKey,
      sealed.envelope.iv,
      sealed.envelope.ciphertext,
    );
    expect(decodeSecretText(plaintext)).toBe(SECRET);

    // Wrong passphrase with the right link key: verifier mismatch.
    const wrongPass = await deriveVaultMaterial(sealed.header, sealed.key, 'wrong passphrase');
    expect(wrongPass.verifier).not.toBe(sealed.verifier);

    // Right passphrase with a wrong link key: verifier mismatch.
    const otherVault = await sealSecret({ secret: 'x', passphrase: PASSPHRASE, kdf: FAST_KDF });
    const wrongLink = await deriveVaultMaterial(sealed.header, otherVault.key, PASSPHRASE);
    expect(wrongLink.verifier).not.toBe(sealed.verifier);

    // The encryption key derived from a wrong passphrase cannot decrypt.
    await expectVaultError(
      decryptVault(
        sealed.header,
        wrongPass.encryptionKey,
        sealed.envelope.iv,
        sealed.envelope.ciphertext,
      ),
      'decrypt_failed',
    );
  });

  it('uses the default Argon2id parameters when none are supplied', async () => {
    const sealed = await sealSecret({ secret: 'default parameters', passphrase: 'a strong passphrase' });
    expect(sealed.header.kdf).toEqual({
      name: 'argon2id',
      memoryKiB: 65536,
      iterations: 3,
      parallelism: 1,
    });
    const material = await deriveVaultMaterial(sealed.header, sealed.key, 'a strong passphrase');
    expect(material.verifier).toBe(sealed.verifier);
  });

  it('does not treat an empty passphrase as passphrase protection', async () => {
    const linkOnly = await sealSecret({ secret: 'no passphrase', passphrase: '' });
    expect(linkOnly.header.mode).toBe('link');
    expect(linkOnly.header.kdf).toBeNull();
    // A passphrase supplied during derivation is ignored for link-only vaults.
    const material = await deriveVaultMaterial(linkOnly.header, linkOnly.key, 'ignored');
    expect(material.verifier).toBe(linkOnly.verifier);
  });

  it('binds the format version, ID, mode, salt and Argon2 parameters into verification and decryption', async () => {
    const sealed = await sealSecret({ secret: SECRET, passphrase: PASSPHRASE, kdf: FAST_KDF });
    const base = await deriveVaultMaterial(sealed.header, sealed.key, PASSPHRASE);
    expect(base.verifier).toBe(sealed.verifier);

    const differentContexts: VaultHeader[] = [
      { ...sealed.header, id: bytesToB64u(new Uint8Array(16)) },
      { ...sealed.header, salt: sealed.header.salt.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) },
      {
        ...sealed.header,
        kdf: { ...(sealed.header.kdf as NonNullable<VaultHeader['kdf']>), iterations: 3 },
      },
      {
        ...sealed.header,
        kdf: { ...(sealed.header.kdf as NonNullable<VaultHeader['kdf']>), memoryKiB: 32768 },
      },
      {
        ...sealed.header,
        kdf: { ...(sealed.header.kdf as NonNullable<VaultHeader['kdf']>), parallelism: 2 },
      },
    ];

    for (const header of differentContexts) {
      expect(vaultContext(header)).not.toBe(vaultContext(sealed.header));
      const material = await deriveVaultMaterial(header, sealed.key, PASSPHRASE);
      expect(material.verifier).not.toBe(sealed.verifier);
      await expectVaultError(
        decryptVault(header, material.encryptionKey, sealed.envelope.iv, sealed.envelope.ciphertext),
        'decrypt_failed',
      );
    }

    // Downgrading a passphrase vault to link mode changes the verifier and
    // cannot decrypt with the same key.
    const downgraded: VaultHeader = { ...sealed.header, mode: 'link', kdf: null };
    const linkMaterial = await deriveVaultMaterial(downgraded, sealed.key);
    expect(linkMaterial.verifier).not.toBe(sealed.verifier);
    await expectVaultError(
      decryptVault(downgraded, linkMaterial.encryptionKey, sealed.envelope.iv, sealed.envelope.ciphertext),
      'decrypt_failed',
    );
  });

  it('rejects tampered ciphertext, IV and envelope metadata', async () => {
    const sealed = await sealSecret({ secret: SECRET });
    const material = await deriveVaultMaterial(sealed.header, sealed.key);

    const ciphertextBytes = parseB64u(sealed.envelope.ciphertext);
    ciphertextBytes[0] = (ciphertextBytes[0] ?? 0) ^ 0x01;
    await expectVaultError(
      decryptVault(sealed.header, material.encryptionKey, sealed.envelope.iv, bytesToB64u(ciphertextBytes)),
      'decrypt_failed',
    );

    const ivBytes = parseB64u(sealed.envelope.iv);
    ivBytes[0] = (ivBytes[0] ?? 0) ^ 0x80;
    await expectVaultError(
      decryptVault(sealed.header, material.encryptionKey, bytesToB64u(ivBytes), sealed.envelope.ciphertext),
      'decrypt_failed',
    );

    // Truncating the GCM tag is rejected as ciphertext too (it cannot authenticate).
    await expectVaultError(
      decryptVault(
        sealed.header,
        material.encryptionKey,
        sealed.envelope.iv,
        bytesToB64u(ciphertextBytes.subarray(0, 5)),
      ),
      'decrypt_failed',
    );
  });

  it('derives deterministic, domain-separated read tokens bound to both key and ID', async () => {
    const a = await sealSecret({ secret: 'a' });
    const b = await sealSecret({ secret: 'b' });

    const tokenA1 = await computeReadToken(a.key, a.id);
    const tokenA2 = await computeReadToken(a.key, a.id);
    expect(tokenA1).toBe(tokenA2);
    expect(tokenA1).not.toBe(await computeReadToken(a.key, b.id));
    expect(tokenA1).not.toBe(await computeReadToken(b.key, a.id));

    const tokenB = await computeReadToken(b.key, b.id);
    expect(tokenA1).not.toBe(tokenB);
    expect(tokenA1).not.toBe(a.key);
    expect(tokenA1).not.toBe(a.verifier);
  });

  it('rejects invalid inputs and out-of-range KDF parameters', async () => {
    await expectVaultError(sealSecret({ secret: '' }), 'secret_empty');
    await expectVaultError(
      sealSecret({ secret: 'x'.repeat(MAX_SECRET_BYTES + 1) }),
      'secret_too_large',
    );
    await expectVaultError(sealSecret({ secret: 'x', id: 'short' }), 'invalid_id');
    await expectVaultError(
      sealSecret({ secret: 'x', passphrase: 'pw', kdf: { memoryKiB: 1024 } }),
      'invalid_kdf',
    );
    await expectVaultError(
      sealSecret({ secret: 'x', passphrase: 'pw', kdf: { iterations: 1 } }),
      'invalid_kdf',
    );
    await expectVaultError(
      sealSecret({ secret: 'x', passphrase: 'pw', kdf: { parallelism: 5 } }),
      'invalid_kdf',
    );

    const sealed = await sealSecret({ secret: 'x' });
    await expectVaultError(deriveVaultMaterial(sealed.header, 'not-a-key'), 'invalid_key');
    await expectVaultError(
      deriveVaultMaterial({ ...sealed.header, v: 2 as 1 }, sealed.key),
      'invalid_header',
    );

    // A maximum-size secret is accepted.
    const max = await sealSecret({ secret: 'x'.repeat(MAX_SECRET_BYTES) });
    const material = await deriveVaultMaterial(max.header, max.key);
    const plaintext = await decryptVault(max.header, material.encryptionKey, max.envelope.iv, max.envelope.ciphertext);
    expect(plaintext.byteLength).toBe(MAX_SECRET_BYTES);
  });
});

describe('header and envelope parsing', () => {
  it('normalizes valid values and rejects malformed or downgraded shapes', async () => {
    const sealed = await sealSecret({ secret: 'parse me', passphrase: PASSPHRASE, kdf: FAST_KDF });
    expect(parseVaultHeader(JSON.parse(JSON.stringify(sealed.header)))).toEqual(sealed.header);
    expect(parseWireEnvelope(JSON.parse(JSON.stringify(sealed.envelope)))).toEqual(sealed.envelope);

    expect(() => parseVaultHeader({ ...sealed.header, v: 2 })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, id: '../../etc' })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, mode: 'other' })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, mode: 'link', kdf: sealed.header.kdf })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, mode: 'link' })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, kdf: null })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, kdf: { ...sealed.header.kdf, memoryKiB: ARGON2_LIMITS.memoryKiB.max + 1 } })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, kdf: { ...sealed.header.kdf, iterations: 1 } })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, kdf: { ...sealed.header.kdf, name: 'scrypt' } })).toThrow(VaultError);
    expect(() => parseVaultHeader({ ...sealed.header, salt: `${sealed.header.salt}=` })).toThrow(VaultError);

    const linkHeader: VaultHeader = { ...sealed.header, mode: 'link', kdf: null };
    expect(() => parseVaultHeader({ ...linkHeader, kdf: sealed.header.kdf })).toThrow(VaultError);
    expect(() => parseWireEnvelope({ ...sealed.envelope, mode: 'link', kdf: null })).not.toThrow();
    expect(() => parseWireEnvelope({ ...sealed.envelope, ciphertext: bytesToB64u(new Uint8Array(8)) })).toThrow(VaultError);
    expect(() => parseWireEnvelope({ ...sealed.envelope, iv: undefined })).toThrow(VaultError);
    expect(() => parseWireEnvelope({ ...sealed.envelope, kdf: null })).toThrow(VaultError);
  });

  it('constant-time comparison handles equal, different and unequal-length inputs', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });
});
