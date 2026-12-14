package bwapi

import (
	"fmt"
	"strconv"
	"strings"
)

// DeviceTypeCLI matches Bitwarden's CLI DeviceType enum value.
const DeviceTypeCLI = "25"

// Two-factor provider numeric codes used by Bitwarden Identity.
const (
	TwoFactorAuthenticator = 0
	TwoFactorEmail         = 1
	TwoFactorDuo           = 2
	TwoFactorYubiKey       = 3
	TwoFactorRemember      = 5
	TwoFactorOrgDuo        = 6
	TwoFactorWebAuthn      = 7
	TwoFactorRecoveryCode  = 8
)

// PreloginRequest is sent to POST /accounts/prelogin.
type PreloginRequest struct {
	Email string `json:"email"`
}

// PreloginResponse is returned by POST /accounts/prelogin.
type PreloginResponse struct {
	Kdf            int  `json:"kdf"`
	KdfIterations  int  `json:"kdfIterations"`
	KdfMemory      *int `json:"kdfMemory"`
	KdfParallelism *int `json:"kdfParallelism"`
}

// KDFValues returns resolved KDF parameters with Bitwarden defaults.
func (r *PreloginResponse) KDFValues() (kdfType, iters, memMB, parallel int) {
	kdfType = r.Kdf
	iters = r.KdfIterations
	if iters <= 0 {
		if kdfType == 1 {
			iters = 3
		} else {
			iters = 600000
		}
	}
	if r.KdfMemory != nil {
		memMB = *r.KdfMemory
	} else if kdfType == 1 {
		memMB = 64
	}
	if r.KdfParallelism != nil {
		parallel = *r.KdfParallelism
	} else if kdfType == 1 {
		parallel = 4
	}
	return kdfType, iters, memMB, parallel
}

// PublicKeyEncryptionKeyPair represents the account's asymmetric key pair wrapper.
type PublicKeyEncryptionKeyPair struct {
	WrappedPrivateKey string `json:"wrappedPrivateKey"`
	SignedPublicKey   string `json:"signedPublicKey"`
	PublicKey         string `json:"publicKey"`
}

// AccountKeys represents the v2 AccountKeys structure returned on token/profile.
type AccountKeys struct {
	PublicKeyEncryptionKeyPair *PublicKeyEncryptionKeyPair `json:"publicKeyEncryptionKeyPair"`
}

// MasterPasswordUnlock represents MasterPasswordUnlock inside UserDecryptionOptions.
type MasterPasswordUnlock struct {
	Salt                      string            `json:"salt"`
	Kdf                       *PreloginResponse `json:"kdf"`
	MasterKeyEncryptedUserKey string            `json:"masterKeyEncryptedUserKey"`
	MasterKeyWrappedUserKey   string            `json:"masterKeyWrappedUserKey"`
}

// WebAuthnPrfOption represents WebAuthnPrfOption inside UserDecryptionOptions.
type WebAuthnPrfOption struct {
	EncryptedPrivateKey string   `json:"encryptedPrivateKey"`
	EncryptedUserKey    string   `json:"encryptedUserKey"`
	CredentialID        string   `json:"credentialId"`
	Transports          []string `json:"transports"`
}

// UserDecryptionOptions contains account decryption options returned by Identity.
type UserDecryptionOptions struct {
	HasMasterPassword    bool                  `json:"hasMasterPassword"`
	MasterPasswordUnlock *MasterPasswordUnlock `json:"masterPasswordUnlock"`
	WebAuthnPrfOption    *WebAuthnPrfOption    `json:"webAuthnPrfOption"`
}

// TokenResponse represents the OAuth2 /connect/token response from Bitwarden Identity.
type TokenResponse struct {
	AccessToken           string                 `json:"access_token"`
	ExpiresIn             int                    `json:"expires_in"`
	TokenType             string                 `json:"token_type"`
	RefreshToken          string                 `json:"refresh_token"`
	Key                   string                 `json:"Key"`
	PrivateKey            string                 `json:"PrivateKey"`
	AccountKeys           *AccountKeys           `json:"AccountKeys"`
	TwoFactorToken        string                 `json:"TwoFactorToken"`
	Kdf                   int                    `json:"Kdf"`
	KdfIterations         int                    `json:"KdfIterations"`
	KdfMemory             *int                   `json:"KdfMemory"`
	KdfParallelism        *int                   `json:"KdfParallelism"`
	ForcePasswordReset    bool                   `json:"ForcePasswordReset"`
	APIUseKeyConnector    bool                   `json:"ApiUseKeyConnector"`
	UserDecryptionOptions *UserDecryptionOptions `json:"UserDecryptionOptions"`
}

// ProtectedUserKey returns the master-key-encrypted User Symmetric Key from either
// UserDecryptionOptions.MasterPasswordUnlock or the legacy top-level Key field.
func (t *TokenResponse) ProtectedUserKey() string {
	if t == nil {
		return ""
	}
	if t.UserDecryptionOptions != nil && t.UserDecryptionOptions.MasterPasswordUnlock != nil {
		mpu := t.UserDecryptionOptions.MasterPasswordUnlock
		if mpu.MasterKeyEncryptedUserKey != "" {
			return mpu.MasterKeyEncryptedUserKey
		}
		if mpu.MasterKeyWrappedUserKey != "" {
			return mpu.MasterKeyWrappedUserKey
		}
	}
	return t.Key
}

// WrappedPrivateKey returns the user-key-encrypted PKCS#8 private key from either
// AccountKeys or the legacy top-level PrivateKey field.
func (t *TokenResponse) WrappedPrivateKey() string {
	if t == nil {
		return ""
	}
	if t.AccountKeys != nil && t.AccountKeys.PublicKeyEncryptionKeyPair != nil {
		if k := t.AccountKeys.PublicKeyEncryptionKeyPair.WrappedPrivateKey; k != "" {
			return k
		}
	}
	return t.PrivateKey
}

// PublicKeyCredentialDescriptor matches WebAuthn's allowCredentials entry.
type PublicKeyCredentialDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

// PublicKeyCredentialRequestOptions matches Bitwarden's WebAuthn assertion options.
type PublicKeyCredentialRequestOptions struct {
	Challenge        string                          `json:"challenge"`
	RPID             string                          `json:"rpId"`
	AllowCredentials []PublicKeyCredentialDescriptor `json:"allowCredentials"`
	Timeout          int                             `json:"timeout"`
	UserVerification string                          `json:"userVerification"`
}

// WebAuthnAssertionOptionsEnvelope is returned by GET /accounts/webauthn/assertion-options.
type WebAuthnAssertionOptionsEnvelope struct {
	Options PublicKeyCredentialRequestOptions `json:"options"`
	Token   string                            `json:"token"`
}

// WebAuthnLoginAssertionData holds the response payload for grant_type=webauthn.
type WebAuthnLoginAssertionData struct {
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	ClientDataJSON    string `json:"clientDataJSON"`
	UserHandle        string `json:"userHandle"`
}

// WebAuthnLoginAssertionPayload matches Bitwarden's WebAuthnLoginAssertionResponseRequest.
// Extensions MUST stay empty so PRF secrets never leave the client/daemon.
type WebAuthnLoginAssertionPayload struct {
	ID         string                     `json:"id"`
	RawID      string                     `json:"rawId"`
	Type       string                     `json:"type"`
	Extensions map[string]any             `json:"extensions"`
	Response   WebAuthnLoginAssertionData `json:"response"`
}

// WebAuthnTwoFactorData holds the response payload for WebAuthn 2FA provider 7.
type WebAuthnTwoFactorData struct {
	AuthenticatorData string `json:"authenticatorData"`
	ClientDataJSON    string `json:"clientDataJson"`
	Signature         string `json:"signature"`
}

// WebAuthnTwoFactorPayload matches apps/web/src/connectors/common-webauthn.ts buildDataString.
type WebAuthnTwoFactorPayload struct {
	ID         string                `json:"id"`
	RawID      string                `json:"rawId"`
	Type       string                `json:"type"`
	Extensions map[string]any        `json:"extensions"`
	Response   WebAuthnTwoFactorData `json:"response"`
}

// TwoFactorErrorResponse represents the Identity 2FA challenge JSON body.
type TwoFactorErrorResponse struct {
	Error                   string                    `json:"error"`
	ErrorDescription        string                    `json:"error_description"`
	TwoFactorProviders      []int                     `json:"TwoFactorProviders"`
	TwoFactorProviders2     map[string]map[string]any `json:"TwoFactorProviders2"`
	SsoEmail2faSessionToken string                    `json:"SsoEmail2faSessionToken"`
	Email                   string                    `json:"Email"`
	ErrorModel              *APIErrorModel            `json:"ErrorModel"`
}

// APIErrorModel captures structured Bitwarden ErrorModel payloads.
type APIErrorModel struct {
	Message          string              `json:"Message"`
	ValidationErrors map[string][]string `json:"ValidationErrors"`
}

// TwoFactorRequiredError is returned when /connect/token requires 2FA or new-device OTP.
type TwoFactorRequiredError struct {
	Providers       []int
	ProviderData    map[string]map[string]any
	NewDeviceOTP    bool
	Message         string
	WebAuthnOptions *PublicKeyCredentialRequestOptions
}

func (e *TwoFactorRequiredError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.NewDeviceOTP {
		return "new device verification code required"
	}
	return fmt.Sprintf("two-factor authentication required (providers: %v)", e.Providers)
}

// APIError represents an HTTP error returned by Bitwarden Identity or API.
type APIError struct {
	StatusCode int
	ErrorCode  string
	Message    string
}

func (e *APIError) Error() string {
	switch {
	case e.Message != "" && e.ErrorCode != "":
		return fmt.Sprintf("bwapi: HTTP %d (%s): %s", e.StatusCode, e.ErrorCode, e.Message)
	case e.Message != "":
		return fmt.Sprintf("bwapi: HTTP %d: %s", e.StatusCode, e.Message)
	default:
		return fmt.Sprintf("bwapi: HTTP %d", e.StatusCode)
	}
}

// SyncResponse represents GET /api/sync.
type SyncResponse struct {
	Profile     *ProfileResponse     `json:"Profile"`
	Folders     []FolderResponse     `json:"Folders"`
	Ciphers     []CipherResponse     `json:"Ciphers"`
	Collections []CollectionResponse `json:"Collections"`
}

// CollectionResponse represents an encrypted collection returned by /api/sync.
type CollectionResponse struct {
	ID             string `json:"Id"`
	OrganizationID string `json:"OrganizationId"`
	Name           string `json:"Name"`
	ExternalID     string `json:"ExternalId"`
	ReadOnly       bool   `json:"ReadOnly"`
	HidePasswords  bool   `json:"HidePasswords"`
	Manage         bool   `json:"Manage"`
}

// ProfileOrganization represents an organization entry inside ProfileResponse.
type ProfileOrganization struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Key     string `json:"Key"`
	Enabled bool   `json:"Enabled"`
	Status  int    `json:"Status"`
}

// ProfileResponse represents the user's profile inside SyncResponse.
type ProfileResponse struct {
	ID               string                `json:"Id"`
	Name             string                `json:"Name"`
	Email            string                `json:"Email"`
	Key              string                `json:"Key"`
	PrivateKey       string                `json:"PrivateKey"`
	AccountKeys      *AccountKeys          `json:"AccountKeys"`
	Organizations    []ProfileOrganization `json:"Organizations"`
	OrganizationsNew []ProfileOrganization `json:"OrganizationsNew"`
}

// WrappedPrivateKey returns the user's wrapped private key from ProfileResponse.
func (p *ProfileResponse) WrappedPrivateKey() string {
	if p == nil {
		return ""
	}
	if p.AccountKeys != nil && p.AccountKeys.PublicKeyEncryptionKeyPair != nil {
		if k := p.AccountKeys.PublicKeyEncryptionKeyPair.WrappedPrivateKey; k != "" {
			return k
		}
	}
	return p.PrivateKey
}

// FolderResponse represents an encrypted folder returned by /api/sync.
type FolderResponse struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	RevisionDate string `json:"RevisionDate"`
}

// PasswordHistoryAPI represents a Bitwarden cipher password history entry.
type PasswordHistoryAPI struct {
	Password     string `json:"Password"`
	LastUsedDate string `json:"LastUsedDate"`
}

// Fido2CredentialAPI represents a stored WebAuthn passkey on LoginAPI.
type Fido2CredentialAPI struct {
	CredentialID    string `json:"CredentialId"`
	KeyType         string `json:"KeyType"`
	KeyAlgorithm    string `json:"KeyAlgorithm"`
	KeyCurve        string `json:"KeyCurve"`
	KeyValue        string `json:"KeyValue"`
	RPID            string `json:"RpId"`
	UserHandle      string `json:"UserHandle"`
	UserName        string `json:"UserName"`
	Counter         string `json:"Counter"`
	RPName          string `json:"RpName"`
	UserDisplayName string `json:"UserDisplayName"`
	Discoverable    string `json:"Discoverable"`
	CreationDate    string `json:"CreationDate"`
}

// FlexSize parses Bitwarden size fields encoded as either JSON strings or numbers.
type FlexSize int64

// MarshalJSON encodes FlexSize as a decimal string matching Bitwarden's REST API.
func (s FlexSize) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatInt(int64(s), 10) + `"`), nil
}

// UnmarshalJSON parses FlexSize from either a JSON string or integer literal.
func (s *FlexSize) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" || raw == `""` {
		*s = 0
		return nil
	}
	if strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) {
		unq, err := strconv.Unquote(raw)
		if err != nil {
			return err
		}
		raw = strings.TrimSpace(unq)
		if raw == "" {
			*s = 0
			return nil
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return err
	}
	*s = FlexSize(v)
	return nil
}

// AttachmentAPI represents an encrypted file attachment on a Bitwarden cipher.
type AttachmentAPI struct {
	ID       string   `json:"Id"`
	URL      string   `json:"Url"`
	FileName string   `json:"FileName"`
	Size     FlexSize `json:"Size"`
	SizeName string   `json:"SizeName"`
	Key      string   `json:"Key"`
}

// AttachmentShareEntry re-encrypts attachment metadata during PUT /api/ciphers/{id}/share.
type AttachmentShareEntry struct {
	FileName string `json:"FileName"`
	Key      string `json:"Key"`
}

// AttachmentV2Request represents POST /api/ciphers/{id}/attachment/v2.
type AttachmentV2Request struct {
	Key      string `json:"Key"`
	FileName string `json:"FileName"`
	FileSize int64  `json:"FileSize"`
}

// AttachmentV2Response represents the two-phase upload response from /attachment/v2.
type AttachmentV2Response struct {
	AttachmentID   string          `json:"AttachmentId"`
	URL            string          `json:"Url"`
	FileUploadType int             `json:"FileUploadType"`
	CipherResponse *CipherResponse `json:"CipherResponse"`
}

// CipherResponse represents an encrypted cipher returned by /api/sync.
type CipherResponse struct {
	ID              string               `json:"Id"`
	OrganizationID  string               `json:"OrganizationId"`
	FolderID        string               `json:"FolderId"`
	CollectionIDs   []string             `json:"CollectionIds"`
	Type            int                  `json:"Type"`
	Name            string               `json:"Name"`
	Notes           string               `json:"Notes"`
	Key             string               `json:"Key"`
	Favorite        bool                 `json:"Favorite"`
	Reprompt        int                  `json:"Reprompt"`
	RevisionDate    string               `json:"RevisionDate"`
	DeletedDate     string               `json:"DeletedDate"`
	Login           *LoginAPI            `json:"Login"`
	SecureNote      *SecureNoteAPI       `json:"SecureNote"`
	Card            *CardAPI             `json:"Card"`
	Identity        *IdentityAPI         `json:"Identity"`
	SSHKey          *SSHKeyAPI           `json:"SshKey"`
	Fields          []FieldAPI           `json:"Fields"`
	PasswordHistory []PasswordHistoryAPI `json:"PasswordHistory"`
	Attachments     []AttachmentAPI      `json:"Attachments"`
}

// LoginAPI holds encrypted Login cipher fields.
type LoginAPI struct {
	Username         string               `json:"Username"`
	Password         string               `json:"Password"`
	Totp             string               `json:"Totp"`
	Uris             []LoginURIAPI        `json:"Uris"`
	Fido2Credentials []Fido2CredentialAPI `json:"Fido2Credentials,omitempty"`
}

// LoginURIAPI holds an encrypted login URI entry.
type LoginURIAPI struct {
	URI   string `json:"Uri"`
	Match *int   `json:"Match"`
}

// SecureNoteAPI holds encrypted Secure Note cipher options.
type SecureNoteAPI struct {
	Type int `json:"Type"`
}

// CardAPI holds encrypted Card cipher fields.
type CardAPI struct {
	CardholderName string `json:"CardholderName"`
	Brand          string `json:"Brand"`
	Number         string `json:"Number"`
	ExpMonth       string `json:"ExpMonth"`
	ExpYear        string `json:"ExpYear"`
	Code           string `json:"Code"`
}

// IdentityAPI holds encrypted Identity cipher fields.
type IdentityAPI struct {
	Title          string `json:"Title"`
	FirstName      string `json:"FirstName"`
	MiddleName     string `json:"MiddleName"`
	LastName       string `json:"LastName"`
	Username       string `json:"Username"`
	Company        string `json:"Company"`
	Email          string `json:"Email"`
	Phone          string `json:"Phone"`
	Address1       string `json:"Address1"`
	Address2       string `json:"Address2"`
	Address3       string `json:"Address3"`
	City           string `json:"City"`
	State          string `json:"State"`
	PostalCode     string `json:"PostalCode"`
	Country        string `json:"Country"`
	SSN            string `json:"SSN"`
	PassportNumber string `json:"PassportNumber"`
	LicenseNumber  string `json:"LicenseNumber"`
}

// SSHKeyAPI holds encrypted SSH Key cipher (Type 5) fields.
type SSHKeyAPI struct {
	PrivateKey     string `json:"PrivateKey"`
	PublicKey      string `json:"PublicKey"`
	KeyFingerprint string `json:"KeyFingerprint"`
}

// FieldAPI holds an encrypted custom cipher field.
type FieldAPI struct {
	Name     string `json:"Name"`
	Value    string `json:"Value"`
	Type     int    `json:"Type"`
	LinkedID *int   `json:"LinkedId,omitempty"`
}

// CipherRequest represents a Bitwarden create or update cipher payload.
type CipherRequest struct {
	Type            int                             `json:"Type"`
	FolderID        *string                         `json:"FolderId"`
	OrganizationID  *string                         `json:"OrganizationId,omitempty"`
	Name            string                          `json:"Name"`
	Notes           *string                         `json:"Notes"`
	Key             *string                         `json:"Key,omitempty"`
	Favorite        bool                            `json:"Favorite"`
	Reprompt        int                             `json:"Reprompt"`
	Login           *LoginAPI                       `json:"Login,omitempty"`
	SecureNote      *SecureNoteAPI                  `json:"SecureNote,omitempty"`
	Card            *CardAPI                        `json:"Card,omitempty"`
	Identity        *IdentityAPI                    `json:"Identity,omitempty"`
	SSHKey          *SSHKeyAPI                      `json:"SshKey,omitempty"`
	Fields          []FieldAPI                      `json:"Fields,omitempty"`
	PasswordHistory []PasswordHistoryAPI            `json:"PasswordHistory,omitempty"`
	Attachments2    map[string]AttachmentShareEntry `json:"Attachments2,omitempty"`
}

// CipherCreateOrgRequest represents POST /api/ciphers/create for creating a cipher in an organization.
type CipherCreateOrgRequest struct {
	Cipher        *CipherRequest `json:"Cipher"`
	CollectionIDs []string       `json:"CollectionIds"`
}

// CipherShareRequest represents PUT /api/ciphers/{id}/share for moving a cipher into an organization.
type CipherShareRequest struct {
	Cipher        *CipherRequest `json:"Cipher"`
	CollectionIDs []string       `json:"CollectionIds"`
}

// CipherCollectionsRequest represents PUT /api/ciphers/{id}/collections.
type CipherCollectionsRequest struct {
	CollectionIDs []string `json:"CollectionIds"`
}

// BulkCipherIDsRequest represents DELETE /api/ciphers bulk deletion body.
type BulkCipherIDsRequest struct {
	IDs []string `json:"ids"`
}

// FolderRequest represents a Bitwarden create/update folder payload.
type FolderRequest struct {
	Name string `json:"Name"`
}

func parseWebAuthn2FAOptions(data map[string]map[string]any) *PublicKeyCredentialRequestOptions {
	if len(data) == 0 {
		return nil
	}
	raw, ok := data[strconv.Itoa(TwoFactorWebAuthn)]
	if !ok || len(raw) == 0 {
		return nil
	}
	var opts PublicKeyCredentialRequestOptions
	for k, v := range raw {
		applyWebAuthn2FAField(&opts, k, v)
	}
	if opts.Challenge == "" {
		return nil
	}
	return &opts
}

func applyWebAuthn2FAField(opts *PublicKeyCredentialRequestOptions, k string, v any) {
	switch strings.ToLower(k) {
	case "challenge":
		if s, ok := v.(string); ok {
			opts.Challenge = s
		}
	case "rpid":
		if s, ok := v.(string); ok {
			opts.RPID = s
		}
	case "userverification":
		if s, ok := v.(string); ok {
			opts.UserVerification = s
		}
	case "timeout":
		if f, ok := v.(float64); ok {
			opts.Timeout = int(f)
		}
	case "allowcredentials":
		opts.AllowCredentials = parseAllowCredentials(v)
	}
}

func parseAllowCredentials(v any) []PublicKeyCredentialDescriptor {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []PublicKeyCredentialDescriptor
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if desc := parseCredentialDescriptor(m); desc.ID != "" {
			out = append(out, desc)
		}
	}
	return out
}

func parseCredentialDescriptor(m map[string]any) PublicKeyCredentialDescriptor {
	var desc PublicKeyCredentialDescriptor
	for dk, dv := range m {
		switch strings.ToLower(dk) {
		case "type":
			desc.Type, _ = dv.(string)
		case "id":
			desc.ID, _ = dv.(string)
		case "transports":
			desc.Transports = parseStringSlice(dv)
		}
	}
	return desc
}

func parseStringSlice(v any) []string {
	ts, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		if s, ok := t.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
