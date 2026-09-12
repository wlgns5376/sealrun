// Package sealrun exposes the files the binary installs for AI agents:
// the Claude Code guard hook and the skill definition. They live at the
// repository root so humans can read them, and are embedded so
// `sealrun install-skill` works from any installed binary.
package sealrun

import "embed"

// Assets holds hooks/sealrun-guard.sh and skills/sealrun/SKILL.md.
//
//go:embed hooks/sealrun-guard.sh skills/sealrun/SKILL.md
var Assets embed.FS
