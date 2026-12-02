/*
 * Hosted call handshake (0.11.0): drives `sentient-call-hybrid-v1` inside the isolated secret host.
 * Published as @sentient012/security/call/hosted.
 *
 * The protocol is unchanged - the host runs the SAME CallPqcHandshake implementation (call/handshake.ts), so the wire
 * messages, transcripts, signatures, KDF and key confirmation are byte-identical to a peer that runs the handshake in
 * its own realm (the Business Terminal browser engine does). What moves is where the secrets live:
 *
 *   realm (React Native)          isolated host (separate JS realm owned by native code)
 *   --------------------          ------------------------------------------------------
 *   public wire messages   <-->   ephemeral X25519 / ML-KEM private keys (vault handles)
 *   DTLS fingerprints             hybrid signing (vault handles)
 *   peer's public bundle          X25519 + ML-KEM shared secrets
 *   security state                media base key, and every rekey key K(n)
 *
 * The media key is installed into libwebrtc's frame cryptor by the native key-vault module (`frameInstallKey`), which
 * reaches the WebRTC key-provider registry directly; no operation returns it. A realm that only holds this client
 * therefore cannot read, export or log the media key - see docs/call-media-isolation.md for the exact boundary and
 * what it does not protect (the algorithms still run in software; the OS is trusted).
 *
 * Failure is closed: if the host, the native hand-off or the vault is unavailable the caller must not send media. The
 * app's media gate already withholds tracks until the frame cryptor reports authenticated frames.
 */
import type {
  CallMediaGrant,
  CallPqcSecurityState,
  CallPqcWireMessage,
  DeviceCallSigningKeyBundle,
  LocalSigningKeys,
} from "./handshake.js";
import { initialCallPqcSecurityState } from "./handshake.js";
import type { SecretOps } from "../experimental/secret-ops.js";

/** The subset of SecretOps a hosted call needs (satisfied by hostSecretOps' client). */
export type CallMediaOps = Pick<
  SecretOps,
  "callMediaCreate" | "callMediaStep" | "callMediaInstall" | "callMediaAttach" | "callMediaRekey" | "callMediaEnd"
>;

export type HostedHandshakeParams = {
  ops: CallMediaOps;
  role: "caller" | "callee";
  callId: string;
  callerUserId: string;
  calleeUserId: string;
  /** The device call-signing identity. Its private keys must be vault handles (`vault` refs). */
  localIdentity: LocalSigningKeys;
  /** Realm-side directory lookup for the peer's signing bundle (public data). */
  getPeerBundle(deviceKeyId: string): Promise<DeviceCallSigningKeyBundle | null>;
  /** Realm-side binding policy (account, roster, attestation). Default: accept. */
  expectPeer?(bundle: DeviceCallSigningKeyBundle): boolean;
  localDtlsFingerprints(): string[];
  callbacks?: { onSecurityState?(state: CallPqcSecurityState): void };
  /** The frame key index the senders must switch to after this side completed a rekey (no key material). */
  onSendIndex?(index: number): void | Promise<void>;
};

/** Error codes this client raises locally (host failures keep their own codes). */
export class HostedCallError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "HostedCallError";
    this.code = code;
  }
}

export class HostedCallPqcHandshake {
  state: CallPqcSecurityState = initialCallPqcSecurityState();
  onSecurityState: ((state: CallPqcSecurityState) => void) | null = null;
  /** True for this implementation (the app reports which realm holds the media key). */
  readonly hosted = true as const;

  private readonly params: HostedHandshakeParams;
  private handshakeId: string | null = null;
  private secure = false;
  private attestation = false;
  private epoch = 0;
  private ended = false;

  constructor(params: HostedHandshakeParams) {
    if (!params?.ops) throw new HostedCallError("hosted_ops");
    const refs = params.localIdentity?.vault;
    if (!refs || typeof refs.ed25519 !== "string" || typeof refs.mlDsa !== "string") {
      throw new HostedCallError("hosted_identity_required", "A hosted call needs call-signing keys held by the key vault.");
    }
    this.params = params;
  }

  private emit() {
    this.params.callbacks?.onSecurityState?.(this.state);
    this.onSecurityState?.(this.state);
  }

  private apply(state: CallPqcSecurityState | undefined, secure: boolean) {
    if (state && typeof state === "object") this.state = state;
    if (secure) {
      this.secure = true;
      const verified = this.state.peerAttestationVerified;
      this.attestation = verified;
      this.state = {
        ...this.state,
        state: verified ? "pq_authenticated" : "pq_signed_unattested_device",
        fallbackReason: null,
        keyConfirmationPassed: this.params.role === "callee" ? true : this.state.keyConfirmationPassed,
      };
    }
    this.emit();
  }

  /** Creates the host-side handshake once (caller: also builds "hello"). */
  private async ensure(): Promise<{ handshakeId: string; message: unknown } | null> {
    if (this.ended) throw new HostedCallError("hosted_ended");
    if (this.handshakeId) return { handshakeId: this.handshakeId, message: null };
    const identity = this.params.localIdentity;
    const created = await this.params.ops.callMediaCreate({
      callId: this.params.callId,
      role: this.params.role,
      callerUserId: this.params.callerUserId,
      calleeUserId: this.params.calleeUserId,
      signing: { credentialId: identity.credentialId, deviceKeyId: identity.deviceKeyId, ed25519: identity.vault!.ed25519, mlDsa: identity.vault!.mlDsa },
      dtlsFingerprints: (this.params.localDtlsFingerprints() ?? []).slice(0, 8),
    });
    this.handshakeId = created.handshakeId;
    this.apply(created.state, false);
    return { handshakeId: created.handshakeId, message: created.message ?? null };
  }

  private async peer(deviceKeyId: string): Promise<{ bundle: DeviceCallSigningKeyBundle; accepted: boolean } | null> {
    if (typeof deviceKeyId !== "string" || !deviceKeyId) return null;
    const bundle = await this.params.getPeerBundle(deviceKeyId).catch(() => null);
    if (!bundle) return null;
    const accepted = this.params.expectPeer ? this.params.expectPeer(bundle) : true;
    return { bundle, accepted };
  }

  /** Caller only: the signed "hello". */
  async buildHello(): Promise<CallPqcWireMessage> {
    if (this.params.role !== "caller") throw new HostedCallError("hosted_role", "buildHello is caller-only");
    const created = await this.ensure();
    if (!created?.message) throw new HostedCallError("hosted_hello");
    return created.message as CallPqcWireMessage;
  }

  /** Callee only: verify "hello", return the signed "accept" (or null when the handshake failed). */
  async handleHelloBuildAccept(message: CallPqcWireMessage): Promise<CallPqcWireMessage | null> {
    if (this.params.role !== "callee") throw new HostedCallError("hosted_role", "handleHelloBuildAccept is callee-only");
    const created = await this.ensure();
    const peer = await this.peer((message as { callerDeviceKeyId?: string })?.callerDeviceKeyId ?? "");
    if (!peer) {
      this.unsupported("peer_no_signing_bundle");
      return null;
    }
    const r = await this.params.ops.callMediaStep({ handshakeId: created!.handshakeId, step: "accept", message, peerBundle: peer.bundle, peerAccepted: peer.accepted });
    this.apply(r.state, r.secure);
    return (r.message as CallPqcWireMessage | null) ?? null;
  }

  /** Caller only: verify "accept", return the signed "confirm". */
  async handleAcceptBuildConfirm(message: CallPqcWireMessage): Promise<CallPqcWireMessage | null> {
    if (this.params.role !== "caller") throw new HostedCallError("hosted_role", "handleAcceptBuildConfirm is caller-only");
    const created = await this.ensure();
    const peer = await this.peer((message as { calleeDeviceKeyId?: string })?.calleeDeviceKeyId ?? "");
    if (!peer) {
      this.unsupported("peer_no_signing_bundle");
      return null;
    }
    const r = await this.params.ops.callMediaStep({ handshakeId: created!.handshakeId, step: "confirm", message, peerBundle: peer.bundle, peerAccepted: peer.accepted });
    this.apply(r.state, r.secure);
    return (r.message as CallPqcWireMessage | null) ?? null;
  }

  /** Callee only: verify "confirm", return the signed "confirmed" (the callee's media key exists after this). */
  async handleConfirmBuildConfirmed(message: CallPqcWireMessage): Promise<CallPqcWireMessage | null> {
    if (this.params.role !== "callee") throw new HostedCallError("hosted_role", "handleConfirmBuildConfirmed is callee-only");
    const created = await this.ensure();
    const r = await this.params.ops.callMediaStep({ handshakeId: created!.handshakeId, step: "confirmed", message });
    this.apply(r.state, r.secure);
    return (r.message as CallPqcWireMessage | null) ?? null;
  }

  /** Caller only: verify the callee's "confirmed". The caller's media key becomes usable after this. */
  async handleConfirmed(message: CallPqcWireMessage): Promise<boolean> {
    if (this.params.role !== "caller") throw new HostedCallError("hosted_role", "handleConfirmed is caller-only");
    const created = await this.ensure();
    const r = await this.params.ops.callMediaStep({ handshakeId: created!.handshakeId, step: "finish", message });
    this.apply(r.state, r.secure);
    return !!(r.message as { ok?: boolean } | null)?.ok;
  }

  getResult(): CallMediaGrant | null {
    const id = this.handshakeId;
    if (!this.secure || !id) return null;
    const ops = this.params.ops;
    const self = this;
    return {
      mediaBaseKey: null,
      peerAttestationVerified: this.attestation,
      // SNT-012-01: the host creates the provider and installs the key; the realm only learns the public handle it may
      // attach frame cryptors to. It cannot name a provider, so it cannot redirect this call's key to another one.
      async installMediaKey(keyIndex = 0) {
        const r = await ops.callMediaInstall({ handshakeId: id, keyIndex });
        return r.providerId;
      },
      // SNT-012-01B: the realm names only the media target. The provider comes from this call's native capability (held
      // here) and native code validates the call/peer/provider binding, so one call's key cannot be attached to another
      // call's sender or receiver.
      async attachFrameCryptor(type: "sender" | "receiver", peerConnectionId: number, rtpId: string) {
        const r = await ops.callMediaAttach({ handshakeId: id, peerConnectionId, rtpId, type });
        return r.cryptorId;
      },
      createRekeyer() {
        return {
          async maybeStart(force = false) {
            const r = await ops.callMediaRekey({ handshakeId: id, force });
            if (r.epoch !== self.epoch) await self.switched(r.epoch, r.keyIndex);
            return (r.message as CallPqcWireMessage | null) ?? null;
          },
          async handle(message: unknown) {
            if (!message || typeof message !== "object") return null;
            const r = await ops.callMediaRekey({ handshakeId: id, message });
            if (r.epoch !== self.epoch) await self.switched(r.epoch, r.keyIndex);
            return (r.message as CallPqcWireMessage | null) ?? null;
          },
          currentEpoch: () => self.epoch,
          dispose: () => {
            void ops.callMediaEnd({ handshakeId: id }).catch(() => undefined);
          },
        };
      },
    };
  }

  /** This side switched to a new epoch: tell the engine which senders' key index to use (public information). */
  private async switched(epoch: number, keyIndex: number) {
    this.epoch = epoch;
    try {
      await this.params.onSendIndex?.(keyIndex);
    } catch {
      /* the engine reports its own cryptor state */
    }
    this.emit();
  }

  /** Peer has no registered signing bundle (legacy/incapable): never silently claimed as protected. */
  markUnsupportedPeer(reason: string) {
    this.unsupported(reason);
  }

  markTransportFallback(reason: string) {
    if (this.state.state === "pq_authenticated" || this.state.state === "pq_signed_unattested_device") return;
    this.state = { ...this.state, state: "standard_encrypted", fallbackReason: reason };
    this.emit();
  }

  private unsupported(reason: string) {
    this.state = { ...this.state, state: "unsupported", fallbackReason: reason };
    this.emit();
  }

  /** Ends this call in the host: wipes the media key, the rekey key and the ephemeral handles. Idempotent. */
  async dispose(): Promise<void> {
    const id = this.handshakeId;
    this.ended = true;
    this.secure = false;
    this.handshakeId = null;
    if (!id) return;
    await this.params.ops.callMediaEnd({ handshakeId: id }).catch(() => undefined);
  }
}
