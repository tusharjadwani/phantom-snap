/* tslint:disable */
/* eslint-disable */

/**
 * WASM handle for an encrypted media blob. Dropping this handle zeroizes the
 * internal AES-256 key buffer in WASM linear memory.
 */
export class MediaEncryptResult {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly ciphertext: Uint8Array;
    readonly iv: Uint8Array;
    readonly key: Uint8Array;
    readonly sha256: Uint8Array;
}

/**
 * `wasm-bindgen` wrapper around [`MlsEngine`]. Private keys never cross this
 * boundary except inside `export_snapshot()`, which stays strictly inside
 * `crypto.worker.ts` and is encrypted before writing to IndexedDB.
 */
export class MlsClient {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Accepts a JSON array of base64-encoded KeyPackages.
     */
    add_members(group_id: Uint8Array | number[], key_packages_json: string): string;
    create_group(group_id: Uint8Array | number[]): string;
    static create_identity(user_id: string, device_id: string): MlsClient;
    device_id(): string;
    encrypt_application_message(group_id: Uint8Array | number[], plaintext: Uint8Array | number[]): string;
    export_snapshot(): Uint8Array;
    /**
     * Returns a JSON array of base64-encoded MLS KeyPackages (`1..=50`).
     */
    generate_key_packages(count: number): string;
    identity_pub_key(): Uint8Array;
    static import_snapshot(bytes: Uint8Array | number[]): MlsClient;
    join_group_from_welcome(welcome_bytes: Uint8Array | number[]): string;
    process_incoming_message(group_id: Uint8Array | number[], message_bytes: Uint8Array | number[]): string;
    self_update(group_id: Uint8Array | number[]): string;
    signature_pub_key(): Uint8Array;
    user_id(): string;
}

/**
 * Returns the version identifier for the PhantomSnap crypto WASM core.
 */
export function crypto_core_version(): string;

/**
 * Returns the version identifier for the PhantomSnap crypto WASM core.
 */
export function crypto_wasm_version(): string;

/**
 * Verifies `SHA-256(ciphertext)` in constant time before decrypting with
 * AES-256-GCM and the bound `aad`.
 */
export function decrypt_media_blob_wasm(ciphertext: Uint8Array | number[], key: Uint8Array | number[], iv: Uint8Array | number[], expected_sha256: Uint8Array | number[], aad: Uint8Array | number[]): Uint8Array;

/**
 * Derives a 32-byte vault key via Argon2id v0x13 (`m=32768 KiB, t=3, p=1`).
 */
export function derive_vault_key_argon2id(password: Uint8Array | number[], salt: Uint8Array | number[]): Uint8Array;

/**
 * Encrypts a media blob with a fresh CSPRNG AES-256-GCM key and 96-bit IV,
 * returning ciphertext, key, IV, and SHA-256 digest of the ciphertext.
 */
export function encrypt_media_blob_wasm(plaintext: Uint8Array | number[], aad: Uint8Array | number[]): MediaEncryptResult;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_mediaencryptresult_free: (a: number, b: number) => void;
    readonly __wbg_mlsclient_free: (a: number, b: number) => void;
    readonly crypto_core_version: () => [number, number];
    readonly crypto_wasm_version: () => [number, number];
    readonly decrypt_media_blob_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
    readonly derive_vault_key_argon2id: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly encrypt_media_blob_wasm: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly mediaencryptresult_ciphertext: (a: number) => [number, number];
    readonly mediaencryptresult_iv: (a: number) => [number, number];
    readonly mediaencryptresult_key: (a: number) => [number, number];
    readonly mediaencryptresult_sha256: (a: number) => [number, number];
    readonly mlsclient_add_members: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly mlsclient_create_group: (a: number, b: number, c: number) => [number, number, number, number];
    readonly mlsclient_create_identity: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly mlsclient_device_id: (a: number) => [number, number];
    readonly mlsclient_encrypt_application_message: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly mlsclient_export_snapshot: (a: number) => [number, number, number, number];
    readonly mlsclient_generate_key_packages: (a: number, b: number) => [number, number, number, number];
    readonly mlsclient_identity_pub_key: (a: number) => [number, number];
    readonly mlsclient_import_snapshot: (a: number, b: number) => [number, number, number];
    readonly mlsclient_join_group_from_welcome: (a: number, b: number, c: number) => [number, number, number, number];
    readonly mlsclient_process_incoming_message: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly mlsclient_self_update: (a: number, b: number, c: number) => [number, number, number, number];
    readonly mlsclient_signature_pub_key: (a: number) => [number, number];
    readonly mlsclient_user_id: (a: number) => [number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
