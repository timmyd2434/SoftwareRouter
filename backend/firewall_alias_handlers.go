package main

import (
	"fmt"
	"net/http"
	"strings"
)

// handleFirewallAliases handles CRUD operations for firewall aliases
func handleFirewallAliases(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		getFirewallAliases(w, r)
	case http.MethodPost:
		createFirewallAlias(w, r)
	case http.MethodPut:
		updateFirewallAlias(w, r)
	case http.MethodDelete:
		deleteFirewallAlias(w, r)
	default:
		respondWithError(w, ErrGenericInvalidRequest, "Method not allowed", http.StatusMethodNotAllowed, nil)
	}
}

// getFirewallAliases returns all aliases
func getFirewallAliases(w http.ResponseWriter, r *http.Request) {
	store, err := loadFirewallAliases()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load aliases", err)
		return
	}

	writeJSON(w, store.Aliases)
}

// createFirewallAlias creates a new alias
func createFirewallAlias(w http.ResponseWriter, r *http.Request) {
	var newAlias FirewallAlias
	if !decodeJSON(w, r, &newAlias) {
		return
	}

	// Validate alias
	if err := validateAlias(newAlias); err != nil {
		respondInvalidRequest(w, "Validation failed")
		return
	}

	// Load existing aliases
	store, err := loadFirewallAliases()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load aliases", err)
		return
	}

	// Check for duplicate name
	for _, alias := range store.Aliases {
		if strings.EqualFold(alias.Name, newAlias.Name) {
			respondWithError(w, ErrGenericInvalidRequest, fmt.Sprintf("Alias with name '%s' already exists", newAlias.Name), http.StatusConflict, nil)
			return
		}
	}

	// Add new alias
	store.Aliases = append(store.Aliases, newAlias)

	// Save to disk
	if err := saveFirewallAliases(store); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to save aliases", err)
		return
	}

	// Regenerate firewall rules to include new alias
	if err := firewallManager.ApplyFirewallRules(true); err != nil {
		fmt.Printf("Warning: Failed to apply firewall rules after alias creation: %v\n", err)
		// Don't fail the request - alias is saved, firewall will be updated on next apply
	}

	writeJSON(w, map[string]string{"status": "success", "message": "Alias created"})
}

// updateFirewallAlias updates an existing alias
func updateFirewallAlias(w http.ResponseWriter, r *http.Request) {
	var updatedAlias FirewallAlias
	if !decodeJSON(w, r, &updatedAlias) {
		return
	}

	// Validate alias
	if err := validateAlias(updatedAlias); err != nil {
		respondInvalidRequest(w, "Validation failed")
		return
	}

	// Load existing aliases
	store, err := loadFirewallAliases()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load aliases", err)
		return
	}

	// Find and update the alias
	found := false
	for i, alias := range store.Aliases {
		if strings.EqualFold(alias.Name, updatedAlias.Name) {
			store.Aliases[i] = updatedAlias
			found = true
			break
		}
	}

	if !found {
		respondWithError(w, ErrGenericNotFound, fmt.Sprintf("Alias '%s' not found", updatedAlias.Name), http.StatusNotFound, nil)
		return
	}

	// Save to disk
	if err := saveFirewallAliases(store); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to save aliases", err)
		return
	}

	// Regenerate firewall rules
	if err := firewallManager.ApplyFirewallRules(true); err != nil {
		fmt.Printf("Warning: Failed to apply firewall rules after alias update: %v\n", err)
	}

	writeJSON(w, map[string]string{"status": "success", "message": "Alias updated"})
}

// deleteFirewallAlias deletes an alias
func deleteFirewallAlias(w http.ResponseWriter, r *http.Request) {
	// Get alias name from query parameter
	name := r.URL.Query().Get("name")
	if name == "" {
		respondInvalidRequest(w, "Alias name is required")
		return
	}

	// Load existing aliases
	store, err := loadFirewallAliases()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load aliases", err)
		return
	}

	// Find and remove the alias
	found := false
	newAliases := []FirewallAlias{}
	for _, alias := range store.Aliases {
		if strings.EqualFold(alias.Name, name) {
			found = true
			continue // Skip this alias (delete it)
		}
		newAliases = append(newAliases, alias)
	}

	if !found {
		respondWithError(w, ErrGenericNotFound, "Alias not found", http.StatusNotFound, nil)
		return
	}

	store.Aliases = newAliases

	// Save to disk
	if err := saveFirewallAliases(store); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to save aliases", err)
		return
	}

	// Regenerate firewall rules
	if err := firewallManager.ApplyFirewallRules(true); err != nil {
		fmt.Printf("Warning: Failed to apply firewall rules after alias deletion: %v\n", err)
	}

	writeJSON(w, map[string]string{"status": "success", "message": "Alias deleted"})
}
