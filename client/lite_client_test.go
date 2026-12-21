package client

import (
	_ "embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// withAltNoErrCode rewrites the XMO_NO_ERR code in a canned response to the one
// some firmware (such as the F@st 5690) reports instead. The description is left
// alone, so the response still says there was no error.
func withAltNoErrCode(response string) string {
	return strings.ReplaceAll(response, `"code": 16777238`, `"code": 16777239`)
}

var (
	//go:embed testdata/fast5670/auth_success_response.json
	authSuccessResponse string
	//go:embed testdata/fast5670/device_success_response.json
	deviceSuccessResponse string
	//go:embed testdata/fast5670/device_sentinel_timestamp_response.json
	deviceSentinelTimestampResponse string
	//go:embed testdata/fast5670/device_error_response.json
	deviceErrorResponse string
	//go:embed testdata/fast5670/resource_usage_success_response.json
	resourceUsageSuccessResponse string
	//go:embed testdata/fast5670/resource_usage_unknown_path_response.json
	resourceUsageUnknownPathResponse string
	//go:embed testdata/fast5670/resource_usage_error_response.json
	resourceUsageErrorResponse string
)

// createLiteClientToTestServer creates a test server.
func createLiteClientToTestServer(tb testing.TB, mockData string) *LiteClient {
	tb.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := map[string]requestBody{}

		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // limit request body to 1MB. linter is happy

		err := json.Unmarshal([]byte(r.FormValue("req")), &payload)
		if err != nil {
			tb.Fatalf("failed to unmarshal request body: %v", err)
		}

		var data string

		switch payload["request"].Actions[0].Method {
		case "logIn", "logOut":
			data = authSuccessResponse
		default:
			data = mockData
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		_, err = w.Write([]byte(data))
		if err != nil {
			tb.Fatalf("Failed to write body: %v", err)
		}
	}))

	tb.Cleanup(server.Close)
	addr := server.URL[7:] // strip protocol

	return NewLite(addr, "admin", "", EncryptionMethodSHA512, server.Client(), time.Minute)
}

// TestLiteClientGetDevice tests the GetDevice method with anonymized device data.
func TestLiteClientGetDevice(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, deviceSuccessResponse)

	result, err := lc.GetDevice(t.Context())
	if err != nil {
		t.Fatalf("GetDevice failed: %v", err)
	}

	if result == nil {
		t.Fatal("GetDevice returned nil result")
	}

	device := result.Device

	// Verify device info was parsed
	if device.DeviceInfo.Manufacturer != "SagemCom" {
		t.Errorf("want Manufacturer 'SagemCom', got '%s'", result.Device.DeviceInfo.Manufacturer)
	}

	if device.DeviceInfo.ModelName != "Fast5670_ABRV" {
		t.Errorf("want ModelName 'Fast5670_ABRV', got '%s'", result.Device.DeviceInfo.ModelName)
	}

	if len(device.WiFi.AccessPoints) != 1 {
		t.Errorf("WiFi AccessPoints are missing")
	}

	if len(device.WiFi.Radios) != 1 {
		t.Errorf("WiFi Radios are missing")
	}

	if len(device.WiFi.SSIDs) != 1 {
		t.Errorf("WiFi SSIDs are missing")
	}

	if len(device.Ethernet.Interfaces) != 1 {
		t.Errorf("Ethernet Interfaces are missing")
	}

	if len(device.Optical.Interfaces) != 1 {
		t.Errorf("Optical Interfaces are missing")
	}
}

// TestGetDeviceMixedNumbers tests that both scrapers decode numbers whether
// they're sent as JSON numbers or as strings. The F5688 mixes the two (see
// #287). This mixes them more widely than that device has been seen to.
func TestGetDeviceMixedNumbers(t *testing.T) {
	t.Parallel()

	const (
		info = `"DeviceInfo": {"UpTime": "1", "RebootStatus": "2", "CrashHistory": {"NumberOfCrash": "3"}}`
		wifi = `"WiFi": {
			"AccessPoints": [{"ACs": [{"Stats": {"BytesSent": 4, "BytesReceived": "5"}}]}],
			"Radios": [{"MaxBitRate": "6"}],
			"SSIDs": [{"Stats": {"BytesSent": 7, "BytesReceived": "8", "PacketsSent": ""}}]
		}`
		ethernet = `"Ethernet": {"Interfaces": [{"Stats": {"BytesSent": 9, "ErrorsReceived": "10"}}]}`
		optical  = `"Optical": {"Interfaces": [{"Stats": {"BytesSent": 11, "ErrorsReceived": "12"}}]}`
	)

	action := func(xpath, value string) string {
		return fmt.Sprintf(`{"callbacks": [{
			"result": {"description": "XMO_NO_ERR"}, "xpath": %q, "parameters": {"value": {%s}}
		}]}`, xpath, value)
	}
	reply := func(actions ...string) string {
		return `{"reply": {"actions": [` + strings.Join(actions, ",") + `]}}`
	}

	scrapers := map[string]Scraper{
		"lite": createLiteClientToTestServer(t, reply(
			action(xpathDeviceInfo, info), action(xpathWiFi, wifi),
			action(xpathEthernet, ethernet), action(xpathOptical, optical),
		)),
		"standard": createLiteClientToTestServer(t, reply(
			action("Device", `"Device": {`+strings.Join([]string{info, wifi, ethernet, optical}, ",")+`}`),
		)).client,
	}

	for name, s := range scrapers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result, err := s.GetDevice(t.Context())
			if err != nil {
				t.Fatalf("GetDevice failed: %v", err)
			}

			d := result.Device
			ac := d.WiFi.AccessPoints[0].ACs[0].Stats
			ssid := d.WiFi.SSIDs[0].Stats
			eth := d.Ethernet.Interfaces[0].Stats
			opt := d.Optical.Interfaces[0].Stats

			got := fmt.Sprint(
				d.DeviceInfo.UpTime, d.DeviceInfo.RebootStatus, d.DeviceInfo.CrashHistory.NumberOfCrash,
				" ", ac.BytesSent, " ", ac.BytesReceived, " ", d.WiFi.Radios[0].MaxBitRate/1024/1024,
				ssid.BytesSent, ssid.BytesReceived, ssid.PacketsSent,
				eth.BytesSent, eth.ErrorsReceived, opt.BytesSent, opt.ErrorsReceived,
			)
			if want := "1 2 3 4 5 6 7 8 0 9 10 11 12"; got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestLenientNumbersInvalid tests that values which don't fit the field are
// still rejected, rather than being silently decoded as something else.
func TestLenientNumbersInvalid(t *testing.T) {
	t.Parallel()

	for _, in := range []string{`"abc"`, `" 1"`, `1.5`, `true`, `9223372036854775808`, `"9223372036854775808"`} {
		var v int64
		if err := json.Unmarshal([]byte(in), &v, lenientNumbers); err == nil {
			t.Errorf("decoding %s: want error, got %d", in, v)
		}
	}
}

// TestLiteClientGetDeviceSentinelTimestamps tests that the router's "never set"
// timestamps survive the round trip through GetDevice as the zero time.
func TestLiteClientGetDeviceSentinelTimestamps(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, deviceSentinelTimestampResponse)

	result, err := lc.GetDevice(t.Context())
	if err != nil {
		t.Fatalf("GetDevice failed: %v", err)
	}

	di := result.Device.DeviceInfo

	if di.FirstUseDate != (time.Time{}) {
		t.Errorf("FirstUseDate = %v, want the zero time", di.FirstUseDate)
	}

	if di.BackupTimeStamp != (time.Time{}) {
		t.Errorf("BackupTimeStamp = %v, want the zero time", di.BackupTimeStamp)
	}

	if di.CrashHistory.LastCrashDate != (time.Time{}) {
		t.Errorf("LastCrashDate = %v, want the zero time", di.CrashHistory.LastCrashDate)
	}

	if want := time.Date(2022, 8, 10, 2, 18, 11, 0, time.UTC); !di.BuildDate.Equal(want) {
		t.Errorf("BuildDate = %v, want %v", di.BuildDate, want)
	}
}

// TestLiteClientGetDeviceAltNoErrCode tests that a callback reporting XMO_NO_ERR
// under a code other than ErrNoError.Code is still treated as a success.
func TestLiteClientGetDeviceAltNoErrCode(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, withAltNoErrCode(deviceSuccessResponse))

	result, err := lc.GetDevice(t.Context())
	if err != nil {
		t.Fatalf("GetDevice failed: %v", err)
	}

	if result.Device.DeviceInfo.Manufacturer != "SagemCom" {
		t.Errorf("want Manufacturer 'SagemCom', got '%s'", result.Device.DeviceInfo.Manufacturer)
	}

	if len(result.Device.WiFi.Radios) != 1 {
		t.Errorf("WiFi Radios are missing")
	}
}

// TestLiteClientGetResourceUsage tests the GetResourceUsage method.
func TestLiteClientGetResourceUsage(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, resourceUsageSuccessResponse)

	result, err := lc.GetResourceUsage(t.Context())
	if err != nil {
		t.Fatalf("GetResourceUsage failed: %v", err)
	}

	if result == nil {
		t.Fatal("GetResourceUsage returned nil result")
	}

	// Verify memory status
	if result.TotalMemory != 504160 {
		t.Errorf("want TotalMemory 504160, got %d", result.TotalMemory)
	}

	if result.FreeMemory != 94440 {
		t.Errorf("want FreeMemory 94440, got %d", result.FreeMemory)
	}

	// Load average values should match
	if result.LoadAverage != 2.961426 {
		t.Errorf("want LoadAverage 2.961426, got %f", result.LoadAverage)
	}

	if result.LoadAverage5 != 2.860840 {
		t.Errorf("want LoadAverage5 2.860840, got %f", result.LoadAverage5)
	}

	if result.LoadAverage15 != 2.869141 {
		t.Errorf("want LoadAverage15 2.869141, got %f", result.LoadAverage15)
	}

	// Verify CPU usage
	if result.CPUUsage != 5 {
		t.Errorf("want CPUUsage 5, got %d", result.CPUUsage)
	}
}

// TestLiteClientGetResourceUsageAltNoErrCode tests that a callback reporting
// XMO_NO_ERR under a code other than ErrNoError.Code is still treated as a
// success.
func TestLiteClientGetResourceUsageAltNoErrCode(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, withAltNoErrCode(resourceUsageSuccessResponse))

	result, err := lc.GetResourceUsage(t.Context())
	if err != nil {
		t.Fatalf("GetResourceUsage failed: %v", err)
	}

	if result.TotalMemory != 504160 {
		t.Errorf("want TotalMemory 504160, got %d", result.TotalMemory)
	}

	if result.CPUUsage != 5 {
		t.Errorf("want CPUUsage 5, got %d", result.CPUUsage)
	}
}

// TestLiteClientGetResourceUsageUnknownPath tests that XPaths the device
// doesn't implement are skipped rather than failing the whole request. The
// F@st 5690 has no Device/DeviceInfo/ProcessStatus/LoadAverage or CPUUsage,
// but still reports memory and flash usage.
func TestLiteClientGetResourceUsageUnknownPath(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, resourceUsageUnknownPathResponse)

	result, err := lc.GetResourceUsage(t.Context())
	if err != nil {
		t.Fatalf("GetResourceUsage failed: %v", err)
	}

	if result.TotalMemory != 504160 {
		t.Errorf("want TotalMemory 504160, got %d", result.TotalMemory)
	}

	if result.FreeMemory != 94440 {
		t.Errorf("want FreeMemory 94440, got %d", result.FreeMemory)
	}

	if result.AvailableFlashMemory != 65536 {
		t.Errorf("want AvailableFlashMemory 65536, got %d", result.AvailableFlashMemory)
	}

	// the unimplemented XPaths simply leave their values unset
	if result.LoadAverage != 0 {
		t.Errorf("want LoadAverage 0, got %f", result.LoadAverage)
	}

	if result.CPUUsage != 0 {
		t.Errorf("want CPUUsage 0, got %d", result.CPUUsage)
	}
}

// TestLiteClientGetResourceUsageAllUnknownPaths tests that an unknown XPath is
// only ignorable when something else succeeded. With nothing left to report,
// the error has to stand, or a single-action call would fail further down with
// something unrelated to the actual cause.
func TestLiteClientGetResourceUsageAllUnknownPaths(t *testing.T) {
	t.Parallel()

	const response = `{
		"reply": {
			"uid": 0,
			"id": 2,
			"error": {"code": 16777236, "description": "XMO_REQUEST_ACTION_ERR"},
			"actions": [
				{
					"uid": 1,
					"id": 0,
					"error": {"code": 16777243, "description": "XMO_UNKNOWN_PATH_ERR"},
					"callbacks": []
				},
				{
					"uid": 2,
					"id": 2,
					"error": {"code": 16777243, "description": "XMO_UNKNOWN_PATH_ERR"},
					"callbacks": []
				}
			]
		}
	}`

	lc := createLiteClientToTestServer(t, response)

	_, err := lc.GetResourceUsage(t.Context())
	if err == nil {
		t.Fatal("want error when every action is an unknown path, but got none")
	}

	if !errors.Is(err, ErrUnknownPath) {
		t.Errorf("error %q is not an unknown path error", err)
	}

	// action ID 0 is the memory status XPath
	if !strings.Contains(err.Error(), xpathMemoryStatus) {
		t.Errorf("error %q does not name the failing XPath %q", err, xpathMemoryStatus)
	}
}

// TestLiteClientActionErrorNamesXPath tests that an action error identifies the
// XPath that failed, instead of only repeating the error code, and that an
// error other than an unknown XPath still fails the request even when an
// unknown XPath is reported alongside it.
func TestLiteClientActionErrorNamesXPath(t *testing.T) {
	t.Parallel()

	const response = `{
		"reply": {
			"uid": 0,
			"id": 2,
			"error": {"code": 16777236, "description": "XMO_REQUEST_ACTION_ERR"},
			"actions": [
				{
					"uid": 1,
					"id": 1,
					"error": {"code": 1, "description": "XMO_ACCESS_RESTRICTION_ERR"},
					"callbacks": []
				},
				{
					"uid": 2,
					"id": 3,
					"error": {"code": 16777243, "description": "XMO_UNKNOWN_PATH_ERR"},
					"callbacks": []
				}
			]
		}
	}`

	lc := createLiteClientToTestServer(t, response)

	_, err := lc.GetResourceUsage(t.Context())
	if err == nil {
		t.Fatal("want error for restricted path response, but got none")
	}

	// action ID 1 is the flash memory XPath
	if !strings.Contains(err.Error(), xpathFlashMemoryStatus) {
		t.Errorf("error %q does not name the failing XPath %q", err, xpathFlashMemoryStatus)
	}
}

// TestLiteClientGetDeviceInvalidResponse tests error handling for invalid responses.
func TestLiteClientGetDeviceInvalidResponse(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, `{"invalid":"response"}`)

	_, err := lc.GetDevice(t.Context())
	if err == nil {
		t.Fatal("want error for invalid response, but got none")
	}
}

// TestLiteClientGetResourceUsageInvalidResponse tests error handling for invalid responses.
func TestLiteClientGetResourceUsageInvalidResponse(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, `{"invalid":"response"}`)

	_, err := lc.GetResourceUsage(t.Context())
	if err == nil {
		t.Fatal("want error for invalid response, but got none")
	}
}

// TestLiteClientGetDeviceErrorResponse tests error handling for error code responses.
func TestLiteClientGetDeviceErrorResponse(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, deviceErrorResponse)

	_, err := lc.GetDevice(t.Context())
	if err == nil {
		t.Fatal("want error for error response, but got none")
	}
}

// TestLiteClientGetResourceUsageErrorResponse tests error handling for error code responses.
func TestLiteClientGetResourceUsageErrorResponse(t *testing.T) {
	t.Parallel()

	lc := createLiteClientToTestServer(t, resourceUsageErrorResponse)

	_, err := lc.GetResourceUsage(t.Context())
	if err == nil {
		t.Fatal("want error for error response, but got none")
	}
}
