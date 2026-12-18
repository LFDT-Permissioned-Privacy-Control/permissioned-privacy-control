// Names verified against rpcexecution metadata/state/history handlers and
// rpcengine call/client_trace/utility/raw dispatch. These choices are assistance,
// not a claim that the selected runtime has enabled an operation.
export const NATIVE_METHOD_SECTIONS = [
  { name: 'Network and fees', description: 'Network metadata, node accounts, sync status and fee estimates. Accounts do not grant signing authority.', methods: ['eth_accounts', 'eth_blockNumber', 'eth_chainId', 'eth_feeHistory', 'eth_gasPrice', 'eth_maxPriorityFeePerGas', 'eth_syncing', 'net_listening', 'net_peerCount', 'net_version', 'web3_clientVersion', 'web3_sha3'] },
  { name: 'Account state', description: 'Authorized account state reads under the native read policy.', methods: ['eth_getBalance', 'eth_getCode', 'eth_getStorageAt', 'eth_getProof', 'eth_getTransactionCount'] },
  { name: 'Blocks and history', description: 'Native filtered block, transaction, receipt and log reads.', methods: ['eth_getTransactionByHash', 'eth_getTransactionReceipt', 'eth_getBlockByHash', 'eth_getBlockByNumber', 'eth_getBlockTransactionCountByHash', 'eth_getBlockTransactionCountByNumber', 'eth_getTransactionByBlockHashAndIndex', 'eth_getTransactionByBlockNumberAndIndex', 'eth_getLogs', 'eth_getBlockReceipts'] },
  { name: 'Execution', description: 'Calls, traces, estimates and signed submission still require the configured native runtime and execution rules.', methods: ['eth_call', 'debug_traceCall', 'debug_traceTransaction', 'eth_estimateGas', 'eth_createAccessList', 'eth_sendRawTransaction', 'eth_sendTransaction'] },
] as const
export const NATIVE_METHODS: readonly string[] = NATIVE_METHOD_SECTIONS.flatMap(s => [...s.methods])
export const NATIVE_PRESETS = [
  { name: 'Network reader', description: 'Network identity and fee information.', methods: ['eth_chainId', 'eth_blockNumber', 'net_version', 'net_listening', 'eth_gasPrice', 'eth_feeHistory'] },
  { name: 'Application reader', description: 'Network, account and filtered history reads with eth_call.', methods: [...NATIVE_METHOD_SECTIONS[0].methods, ...NATIVE_METHOD_SECTIONS[1].methods, ...NATIVE_METHOD_SECTIONS[2].methods, 'eth_call'] },
  { name: 'Transaction application', description: 'Application reads, gas estimation, access lists and already signed submission.', methods: NATIVE_METHODS.filter(m => !['debug_traceCall', 'debug_traceTransaction', 'eth_sendTransaction'].includes(m)) },
  { name: 'Trace developer', description: 'Native read and execution choices, including trace methods.', methods: NATIVE_METHODS.filter(m => m !== 'eth_sendTransaction') },
] as const
export const EXECUTION_CLAIMS = [
  { id: 'admin', name: 'Execution administrator', description: 'Expands to admin, deploy and upgrade execution flags in the native compiler. It does not grant organization administration or bypass frame rules.' },
  { id: 'deploy', name: 'Deploy contracts', description: 'Deployment authority where the selected native profile and qualified source facts support it; creation still needs an execution rule.' },
  { id: 'upgrade', name: 'Upgrade contracts', description: 'Upgrade authority where the native evaluator requires it. The matching execution rule must also allow upgrades.' },
] as const
export function matchingNativePreset(methods: readonly string[]) {
  const selected = new Set(methods)
  return NATIVE_PRESETS.find(p => p.methods.length === selected.size && p.methods.every(m => selected.has(m)))?.name ?? null
}
