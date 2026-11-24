package scripts

type ProvisioningRequest struct {
	UserName    string `json:"userName"`
	Action      string `json:"action"`
	RequestID   string `json:"requestId"`
	CAPublicKey string `json:"caPublicKey,omitempty"`
	Sudo        bool   `json:"sudo,omitempty"`
	// RunAsUser, on provisionCAKeys and provisionSudo grants, is the account
	// the requester may switch to. The grant line forces `sudo -iu <user>`
	// and the sudoers rule allows switching only to that user.
	RunAsUser string `json:"runAsUser,omitempty"`
}

type ProvisioningResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Error   string `json:"error,omitempty"`
}

type Command string

const (
	CommandProvisionUser    Command = "provisionUser"
	CommandProvisionCAKeys  Command = "provisionCAKeys"
	CommandProvisionSudo    Command = "provisionSudo"
	CommandProvisionSession Command = "provisionSession"
)
