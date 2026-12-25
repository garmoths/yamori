// Package deploy embeds what the installer writes to a machine.
package deploy

import _ "embed"

//go:embed install.sh
var InstallScript []byte

//go:embed systemd/yamori.service
var ServerUnit string

//go:embed systemd/yamori-backup.service
var BackupUnit string

//go:embed systemd/yamori-backup.timer
var BackupTimer string
