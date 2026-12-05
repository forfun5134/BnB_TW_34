import { OUTGOING, INCOMING } from './src/protocol/opcodes.ts';
import { registry } from './src/handlers/index.ts';
const handled = [...registry.keys()].sort((a, b) => a - b);
const notClient = handled.filter((p) => !OUTGOING[p]);
console.log('registered handlers:', handled.length);
console.log('handled but never sent by the client:', notClient);
const sentButUnhandled = Object.keys(OUTGOING).map(Number).filter((p) => !registry.has(p)).sort((a,b)=>a-b);
console.log('client sends but we do not handle:', sentButUnhandled);
