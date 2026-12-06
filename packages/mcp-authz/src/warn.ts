/**
 * A warning for whoever runs the server. console.warn, not process.emitWarning:
 * this runs where there is no process (Vercel Edge, Workers without
 * nodejs_compat), and NODE_NO_WARNINGS must not silence a drifted upstream.
 */
export function warn(message: string): void {
  console.warn(message);
}
