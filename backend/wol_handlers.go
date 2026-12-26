package main

import (
	"fmt"
	"net/http"
	"strings"
)

// handleWakeOnLAN handles sending a Wake-on-LAN packet
func handleWakeOnLAN(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, ErrGenericInvalidRequest, "Method not allowed", http.StatusMethodNotAllowed, nil)
		return
	}

	var req struct {
		MACAddress string `json:"macAddress"`
	}

	if !decodeJSON(w, r, &req) {
		return
	}

	if req.MACAddress == "" {
		respondInvalidRequest(w, "MAC address is required")
		return
	}

	// Send Wake-on-LAN packet
	if err := SendWakeOnLAN(req.MACAddress); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to send Wake-on-LAN packet", err)
		return
	}

	writeJSON(w, map[string]string{
		"status":  "success",
		"message": fmt.Sprintf("Wake-on-LAN packet sent to %s", req.MACAddress),
	})
}

// handleGetWoLDevices returns all saved devices
func handleGetWoLDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		respondWithError(w, ErrGenericInvalidRequest, "Method not allowed", http.StatusMethodNotAllowed, nil)
		return
	}

	store, err := loadWoLDevices()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load devices", err)
		return
	}

	out := append([]WoLDevice(nil), store.Devices...)
	for _, dev := range getAccessDevicesSnapshot() {
		alreadySaved := false
		for _, saved := range out {
			if sameMAC(saved.MACAddress, dev.MAC) {
				alreadySaved = true
				break
			}
		}
		if alreadySaved {
			continue
		}
		formattedMAC, err := FormatMAC(dev.MAC)
		if err != nil {
			formattedMAC = strings.ToUpper(dev.MAC)
		}
		label := liveDeviceEnv{}.Label(dev.MAC)
		if label == "" {
			label = dev.ReservedIP
		}
		out = append(out, WoLDevice{
			Name:       label,
			MACAddress: formattedMAC,
			IPAddress:  dev.ReservedIP,
			Interface:  dev.Interface,
			Source:     "device_access",
		})
	}

	writeJSON(w, out)
}

// handleSaveWoLDevice saves a new device
func handleSaveWoLDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, ErrGenericInvalidRequest, "Method not allowed", http.StatusMethodNotAllowed, nil)
		return
	}

	var newDevice WoLDevice
	if !decodeJSON(w, r, &newDevice) {
		return
	}

	// Validate device
	if err := validateWoLDevice(newDevice); err != nil {
		respondInvalidRequest(w, "Validation failed")
		return
	}

	// Format MAC address
	formatted, err := FormatMAC(newDevice.MACAddress)
	if err != nil {
		respondInvalidRequest(w, "Invalid MAC address")
		return
	}
	newDevice.MACAddress = formatted

	// Load existing devices
	store, err := loadWoLDevices()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load devices", err)
		return
	}

	// Check for duplicate name
	if existing := getDeviceByName(store, newDevice.Name); existing != nil {
		respondWithError(w, ErrGenericInvalidRequest, fmt.Sprintf("Device with name '%s' already exists", newDevice.Name), http.StatusConflict, nil)
		return
	}

	// Add device
	store.Devices = append(store.Devices, newDevice)

	// Save to disk
	if err := saveWoLDevices(store); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to save devices", err)
		return
	}

	writeJSON(w, map[string]string{
		"status":  "success",
		"message": "Device saved",
	})
}

// handleDeleteWoLDevice deletes a saved device
func handleDeleteWoLDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		respondWithError(w, ErrGenericInvalidRequest, "Method not allowed", http.StatusMethodNotAllowed, nil)
		return
	}

	name := r.URL.Query().Get("name")
	if name == "" {
		respondInvalidRequest(w, "Device name is required")
		return
	}

	// Load existing devices
	store, err := loadWoLDevices()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load devices", err)
		return
	}

	// Find and remove device
	found := false
	newDevices := []WoLDevice{}
	for _, device := range store.Devices {
		if strings.EqualFold(device.Name, name) {
			found = true
			continue // Skip this device (delete it)
		}
		newDevices = append(newDevices, device)
	}

	if !found {
		respondWithError(w, ErrGenericNotFound, fmt.Sprintf("Device '%s' not found", name), http.StatusNotFound, nil)
		return
	}

	store.Devices = newDevices

	// Save to disk
	if err := saveWoLDevices(store); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to save devices", err)
		return
	}

	writeJSON(w, map[string]string{
		"status":  "success",
		"message": "Device deleted",
	})
}
