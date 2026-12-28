package models

import "encoding/json"

type Task struct {
	ID       string          `json:"id"`
	Status   string          `json:"status"`
	Task     string          `json:"task"`
	TaskData json.RawMessage `json:"task_data,omitempty"`
}

type Win32Release struct {
	InstallerName       string `json:"installer_name"`
	Hash                string `json:"hash"`
	InstallScript       string `json:"install_script"`
	UninstallScript     string `json:"uninstall_script"`
	InstallBinarySize   int64  `json:"install_binary_size"`
	InstallBinaryBucket string `json:"install_binary_bucket"`
}

type WingetRelease struct {
	WingetID string `json:"winget_id"`
}

type DetectionRule struct {
	Type   string                 `json:"type"`
	Config map[string]interface{} `json:"config"`
}

type ReleaseRequirement struct {
	ID             string `json:"id"`
	ScriptName     string `json:"script_name"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
	RunAsSystem    bool   `json:"run_as_system"`
	Hash           string `json:"hash"`
}

type ReleaseScript struct {
	ID             string `json:"_id"`
	Phase          string `json:"phase"`
	Engine         string `json:"engine"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
	RunAsSystem    bool   `json:"run_as_system"`
	ScriptName     string `json:"script_name"`
	StorageID      string `json:"storage_id"`
	Hash           string `json:"hash"`
	ByteSize       int64  `json:"byte_size"`
}

type AssignedRelease struct {
	ID                string               `json:"id"`
	Version           string               `json:"version"`
	AssignType        string               `json:"assign_type"`
	Action            string               `json:"action"`
	InstallerType     string               `json:"installer_type"`
	UninstallPrevious bool                 `json:"uninstall_previous"`
	Win32             *Win32Release        `json:"win32,omitempty"`
	Winget            *WingetRelease       `json:"winget,omitempty"`
	DetectionRules    []DetectionRule      `json:"detection_rules,omitempty"`
	Requirements      []ReleaseRequirement `json:"requirements,omitempty"`
	Scripts           []ReleaseScript      `json:"scripts,omitempty"`
}

type AssignedApp struct {
	IconFileID  string            `json:"icon_file_id,omitempty"`
	ID          string            `json:"id"`
	DisplayName string            `json:"display_name"`
	Publisher   string            `json:"publisher"`
	AutoUpdate  bool              `json:"auto_update"`
	Releases    []AssignedRelease `json:"releases"`
	// ReinstallRequestedAt is set when an administrator asked the hub to reinstall the app on this computer.
	ReinstallRequestedAt *int64 `json:"reinstall_requested_at,omitempty"`
}

type AssignedAppsResponse struct {
	Apps []AssignedApp `json:"apps"`
}

type TaskResponse struct {
	Tasks []Task `json:"tasks"`
}

type Computer struct {
	RustdeskID string    `json:"rustdesk_id,omitempty"`
	Name       string    `json:"name"`
	IP         string    `json:"ip"`
	OS         string    `json:"os"`
	OSVersion  string    `json:"os_version"`
	LoginUser  string    `json:"login_user"`
	IntuneID   string    `json:"intune_id"`
	Hardware   *Hardware `json:"hardware,omitempty"`
	Network    *Network  `json:"network,omitempty"`
	Details    *Details  `json:"details,omitempty"`
}

// Network identifies the adapter that receives wake-up packets and the local
// network it belongs to.
type Network struct {
	MAC    string `json:"mac"`
	Subnet string `json:"subnet"`
	// GatewayMAC tells apart sites that use the same private subnet.
	GatewayMAC string `json:"gateway_mac,omitempty"`
}

type Hardware struct {
	CPUName               string `json:"cpu_name"`
	CPUCores              uint32 `json:"cpu_cores"`
	CPULogicalProcessors  uint32 `json:"cpu_logical_processors"`
	RAMBytes              uint64 `json:"ram_bytes"`
	SystemDrive           string `json:"system_drive"`
	SystemDriveTotalBytes uint64 `json:"system_drive_total_bytes"`
	SystemDriveFreeBytes  uint64 `json:"system_drive_free_bytes"`
}
