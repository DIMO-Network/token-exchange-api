package middleware

import (
	"github.com/DIMO-Network/token-exchange-api/internal/signercheck"
	"github.com/ethereum/go-ethereum/common"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// MessageSignerRequired is the 401 body for a developer JWT that doesn't name its signer.
const MessageSignerRequired = "token does not identify its signer; log in again to get a new one"

// NewSignerRequirer refuses a JWT without the ethereum_address and signer_address claims.
// signercheck.Middleware skips those; every token exchanged here should be checked. Mount
// it between the JWT middleware and the signer check. It lives here because the
// signercheck package is kept identical across services.
func NewSignerRequirer(tokenInfo func(c *fiber.Ctx) (signercheck.TokenInfo, error), logger zerolog.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		tok, err := tokenInfo(c)
		if err != nil {
			return err
		}
		if tok.License == (common.Address{}) || tok.Signer == "" {
			logger.Warn().
				Str("license", tok.License.Hex()).
				Bool("hasSigner", tok.Signer != "").
				Msg("Refused a developer JWT that the signer check would skip.")
			return fiber.NewError(fiber.StatusUnauthorized, MessageSignerRequired)
		}
		return c.Next()
	}
}
