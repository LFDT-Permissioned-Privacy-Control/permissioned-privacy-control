package rpcmethoddata

import "testing"

func TestExplorerMethodsAreExactReadMethods(t *testing.T) {
	for _, name := range ExplorerMethods() {
		if !readMethods[name] || writeMethods[name] || traceMethods[name] || IsBlocked(name) {
			t.Fatalf("Explorer method %s is not a plain read method", name)
		}
	}
	for _, name := range []string{"ETH_CALL", "eth_call ", "eth_sendRawTransaction", "eth_sendTransaction", "eth_getLogs", "eth_getStorageAt", "eth_getProof", "eth_blockNumber", "debug_traceCall", ""} {
		if ExplorerMethod(name) {
			t.Fatalf("%q accepted", name)
		}
	}
	list := ExplorerMethods()
	list[0] = "eth_sendRawTransaction"
	if ExplorerMethod("eth_sendRawTransaction") {
		t.Fatal("returned list aliases the allowlist")
	}
}
