// Package deploy embeds what the installer writes to a machine.
package deploy

import _ "embed"

//go:embed install.sh
var InstallScript []byte

//go:embed systemd/nazar.service
var ServerUnit string

//go:embed systemd/nazar-backup.service
var BackupUnit string

//go:embed systemd/nazar-backup.timer
var BackupTimer string
