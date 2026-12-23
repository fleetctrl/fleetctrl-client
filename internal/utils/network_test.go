package utils

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"KiskaLE/RustDesk-ID/internal/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompareAdapters(t *testing.T) {
	wired := adapter{hardware: true, metric: 25}
	slowWired := adapter{hardware: true, metric: 35}
	wifi := adapter{hardware: true, wifi: true, metric: 5}
	virtual := adapter{metric: 1}
	adapters := []adapter{virtual, wifi, slowWired, wired}
	slices.SortFunc(adapters, compareAdapters)
	assert.Equal(t, []adapter{wired, slowWired, wifi, virtual}, adapters)
}

func TestNetworkInventoryJSON(t *testing.T) {
	data, err := json.Marshal(models.Computer{})
	require.NoError(t, err)
	assert.NotContains(t, string(data), "network")

	data, err = json.Marshal(models.Network{MAC: "aa:bb:cc:dd:ee:ff", Subnet: "10.0.0.0/24"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"mac":"aa:bb:cc:dd:ee:ff","subnet":"10.0.0.0/24"}`, string(data))
}

func TestComputerNetworkMatchesPowerShell(t *testing.T) {
	skipUnlessHardwareTest(t)
	network, err := GetComputerNetwork()
	require.NoError(t, err)
	if network == nil {
		t.Skip("no connected adapter with a default gateway")
	}
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-NetAdapter -IncludeHidden | Where-Object Status -eq 'Up').MacAddress").Output()
	require.NoError(t, err)
	macs := strings.Fields(strings.ToLower(strings.ReplaceAll(string(out), "-", ":")))
	assert.Contains(t, macs, network.MAC)
	t.Logf("%+v", *network)
}
