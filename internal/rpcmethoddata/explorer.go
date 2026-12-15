package rpcmethoddata

import "slices"

// explorerMethods are the read-only JSON-RPC methods an Explorer read token
// may call on the organization RPC route. The HTTP route gate and the RPC
// engines both enforce this one list; names match byte for byte, without
// case folding or policy aliases.
var explorerMethods = []string{
	"eth_call",
	"eth_chainId",
	"eth_estimateGas",
	"eth_feeHistory",
	"eth_gasPrice",
	"eth_getBalance",
	"eth_getBlockByNumber",
	"eth_getCode",
	"eth_getTransactionByHash",
	"eth_getTransactionCount",
	"eth_getTransactionReceipt",
	"eth_maxPriorityFeePerGas",
	"net_version",
}

// ExplorerMethods returns a copy of the Explorer read token's method list.
func ExplorerMethods() []string { return slices.Clone(explorerMethods) }

// ExplorerMethod reports whether an Explorer read token may call name.
func ExplorerMethod(name string) bool { return slices.Contains(explorerMethods, name) }
