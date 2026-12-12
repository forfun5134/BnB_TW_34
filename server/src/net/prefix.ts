// Per-connection prefix state — protocol §2:
// init (102,192,231) and (40,40,3,3); R = RX counter, T = TX counter,
// both advance +3 per successfully consumed/queued frame (32-bit).
// First S→C byte p: s = ((p XOR ((102+R) mod 256)) - 231) mod 256 (latch; no R advance).
// C→S prefix byte = ((s+231) XOR (192+T)) mod 256.

export class PrefixState {
  /** R = Client RX counter (our TX frames); T = Client TX counter (our RX frames).
   *  Init (40,40,3,3) = initial R=40, initial T=40, RX step 3, TX step 3 —
   *  reverse-verified from the protocol §2 synthetic example:
   *  first S→C prefix 0x77 with R=40 → s = ((0x77 ^ (102+40)) - 231) mod 256 = 0x12 (the seed);
   *  after R+=3 (R=43): next p = ((0x12+231) ^ (102+43)) mod 256 = 0x68. */
  R = 40;
  T = 40;
  /** latched s derived from first S→C prefix byte (client side); server picks seed s. */
  s = 0x12;

  static readonly INIT_P = 102;
  static readonly INIT_S = 192;
  static readonly INIT_V = 231;

  /** Server→Client prefix byte (protocol §2: 其後 p = ((s+231) XOR (102+R)) mod 256). */
  txPrefixByte(): number {
    return (((this.s + PrefixState.INIT_V) & 0xff) ^ ((PrefixState.INIT_P + this.R) & 0xff)) & 0xff;
  }

  /** Expected Client→Server prefix byte = ((s+231) XOR (192+T)) mod 256 (0x724FA0). */
  rxPrefixExpected(): number {
    return (((this.s + PrefixState.INIT_V) & 0xff) ^ ((PrefixState.INIT_S + this.T) & 0xff)) & 0xff;
  }

  onTxFrame(): void {
    this.R = (this.R + 3) >>> 0;
  }

  onRxFrame(): void {
    this.T = (this.T + 3) >>> 0;
  }

  /** Body XOR counter for TX frames = R (client RX counter value used by client decoder). */
  txCounter(): number {
    return this.R;
  }

  /** Body XOR counter for RX frames = T (client TX counter value used by client encoder). */
  rxCounter(): number {
    return this.T;
  }
}
