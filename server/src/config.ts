/**
 * Server configuration.  Values can be overridden by environment variables so
 * that the same binary runs locally and in the preview sandbox.
 */
export interface Config {
  /** TCP port the client connects to. */
  port: number;
  hostname: string;
  /** Path of the SQLite file (empty string = in-memory). */
  dbPath: string;
  /** Cipher degree we accept.  The retail client always uses 2. */
  degree: 2;
  /** Log every decoded packet, even ones without a handler. */
  tracePackets: boolean;
  /** Reject connections whose header byte does not match the rolling key. */
  strictHeader: boolean;
}

export const config: Config = {
  port: Number(process.env.BNB_PORT ?? 7000),
  hostname: process.env.BNB_HOST ?? '0.0.0.0',
  dbPath: process.env.BNB_DB ?? 'bnb.sqlite',
  degree: 2,
  tracePackets: process.env.BNB_TRACE !== '0',
  strictHeader: process.env.BNB_STRICT_HEADER !== '0',
};
