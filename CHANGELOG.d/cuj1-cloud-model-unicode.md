section: Fixed
* Stop a crash in the cloud model lookup when a model ID has a non-ASCII character near the start. srxd now compares the provider prefix by bytes and never cuts inside a character.
