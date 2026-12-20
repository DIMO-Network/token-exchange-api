package httpcontroller

import (
	"context"
	"fmt"
	"math/big"
	"net/http"
	"slices"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/DIMO-Network/token-exchange-api/internal/api"
	"github.com/DIMO-Network/token-exchange-api/internal/config"
	"github.com/DIMO-Network/token-exchange-api/internal/middleware"
	"github.com/DIMO-Network/token-exchange-api/internal/models"
	"github.com/DIMO-Network/token-exchange-api/internal/services"
	"github.com/DIMO-Network/token-exchange-api/internal/services/access"
	"github.com/DIMO-Network/token-exchange-api/pkg/tokenclaims"
	"github.com/ethereum/go-ethereum/common"
	"github.com/gofiber/fiber/v2"
)

type DexService interface {
	SignPrivilegePayload(ctx context.Context, req services.PrivilegeTokenDTO) (string, error)
}
type AccessService interface {
	ValidateAccess(ctx context.Context, req *access.AccessRequest, ethAddr common.Address) error
}

var defaultAudience = []string{"dimo.zone"}

const (
	// MaxIDTagCombinations caps len(ids)*len(tags) for one cloud event filter: access is checked per combination.
	MaxIDTagCombinations = 1000
	// MaxEventFilters caps the cloud event filters in one request.
	MaxEventFilters = 100
	// MaxEventFieldLength caps the length of a cloud event filter's type, source, and each id and tag.
	MaxEventFieldLength = 256
)

type TokenExchangeController struct {
	chainID                     uint64
	contractAddressManufacturer common.Address
	// nftContracts are the DIMO ERC-721 contracts tokens are issued for. Any other contract (one the caller deployed)
	// is refused: its "owner" check would be meaningless.
	nftContracts  map[common.Address]struct{}
	dexService    DexService
	accessService AccessService
}

type TokenRequest struct {
	// Asset DID of the asset that permissions are being requested for currently either did:erc721 or did:ethr
	Asset string `json:"asset"`
	// CloudEvents contains requests for access to CloudEvents attached to the specified NFT.
	CloudEvents CloudEvents `json:"cloudEvents"`
	// Permissions is a list of the desired permissions.
	Permissions []string `json:"permissions"`
	// Audience is the intended audience for the token.
	Audience []string `json:"audience" validate:"optional"`

	// TokenID is the NFT token id.
	// If asset is provided, this is ignored.
	// Deprecated: Use Asset instead.
	TokenID int64 `json:"tokenId" example:"7"`
	// Privileges is a list of the desired privileges. It must not be empty.
	// If Permissions are provided, this is ignored.
	// Deprecated: Use Permissions instead.
	Privileges []int64 `json:"privileges" example:"1,2,3,4"`
	// NFTContractAddress is the address of the NFT contract. Privileges will be checked
	// on-chain at this address. Address must be in the 0x format e.g. 0x5FbDB2315678afecb367f032d93F642f64180aa3.
	// Varying case is okay.
	// If asset is provided, this is ignored.
	// Deprecated: Use Asset instead.
	NFTContractAddress string `json:"nftContractAddress" example:"0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF"`
}
type CloudEvents struct {
	Events []models.EventFilter `json:"events"`
}

type TokenResponse struct {
	Token string `json:"token"`
}

func NewTokenExchangeController(settings *config.Settings, dexService DexService, accessService AccessService) (*TokenExchangeController, error) {
	nftContracts := make(map[common.Address]struct{})
	for _, a := range []common.Address{settings.ContractAddressVehicle, settings.ContractAddressManufacturer,
		settings.ContractAddressAftermarketDevice, settings.ContractAddressSyntheticDevice} {
		if a != (common.Address{}) {
			nftContracts[a] = struct{}{}
		}
	}
	return &TokenExchangeController{
		chainID:                     settings.DIMORegistryChainID,
		contractAddressManufacturer: settings.ContractAddressManufacturer,
		nftContracts:                nftContracts,
		dexService:                  dexService,
		accessService:               accessService,
	}, nil
}

// ExchangeToken godoc
// @Description Returns a signed token with the requested privileges.
// @Summary     The authenticated user must have a confirmed Ethereum address with those
// @Summary     privileges on the correct token.
// @Accept      json
// @Param       tokenRequest body httpcontroller.TokenRequest true "Requested privileges: must include address, token id, and privilege ids"
// @Produce     json
// @Success     200 {object} httpcontroller.TokenResponse
// @Security    BearerAuth
// @Router      /tokens/exchange [post]
func (t *TokenExchangeController) ExchangeToken(c *fiber.Ctx) error {
	tokenReq := &TokenRequest{}
	if err := c.BodyParser(tokenReq); err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "Couldn't parse request body.")
	}
	if err := validateAudience(tokenReq.Audience); err != nil {
		return err
	}
	accessReq, err := t.tokenReqToAccessReq(tokenReq)
	if err != nil {
		return err
	}
	if err := validateEventFilters(accessReq.EventFilters); err != nil {
		return err
	}

	if len(accessReq.Permissions) == 0 && len(accessReq.EventFilters) == 0 {
		return fiber.NewError(fiber.StatusBadRequest, "Please provide at least one privilege or cloudevent")
	}

	addDefaultIdentifiers(accessReq)

	ethAddr, err := api.GetUserEthAddr(c)
	if err != nil {
		return err
	}

	err = t.accessService.ValidateAccess(c.Context(), accessReq, ethAddr)
	if err != nil {
		return fmt.Errorf("failed to validate access: %w", err)
	}

	return t.createAndReturnToken(c, tokenReq.Audience, accessReq)
}

// Helper function to create and return the token
func (t *TokenExchangeController) createAndReturnToken(c *fiber.Ctx, aud []string, accessReq *access.AccessRequest) error {
	if len(aud) == 0 {
		aud = defaultAudience
	}

	respSub, err := middleware.GetResponseSubject(c)
	if err != nil {
		return err
	}

	privTokenDTO := services.PrivilegeTokenDTO{
		AccessRequest:   accessReq,
		Audience:        aud,
		ResponseSubject: respSub,
	}

	tk, err := t.dexService.SignPrivilegePayload(c.Context(), privTokenDTO)
	if err != nil {
		return fiber.NewError(fiber.StatusInternalServerError, fmt.Sprintf("Failed to sign privilege payload: %s", err))
	}

	return c.JSON(TokenResponse{
		Token: tk,
	})
}

func (t *TokenExchangeController) tokenReqToAccessReq(tokenReq *TokenRequest) (*access.AccessRequest, error) {
	assetDID, err := assetDIDFromTokenReq(tokenReq, t.chainID)
	if err != nil {
		return nil, err
	}
	if !assetDID.IsAccountLevel() {
		if _, ok := t.nftContracts[assetDID.GetContractAddress()]; !ok {
			return nil, fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("Contract %s is not a DIMO NFT contract.", assetDID.GetContractAddress().Hex()))
		}
	}
	if len(tokenReq.Permissions) == 0 {
		tokenReq.Permissions, err = t.getPermissionsFromPrivileges(tokenReq.Privileges, assetDID.GetContractAddress())
		if err != nil {
			return nil, err
		}
	}
	return &access.AccessRequest{
		Asset:        assetDID,
		Permissions:  tokenReq.Permissions,
		EventFilters: tokenReq.CloudEvents.Events,
	}, nil
}

// validateAudience allows only the default audience: the caller must not be able to name another service.
func validateAudience(aud []string) error {
	for _, a := range aud {
		if a != defaultAudience[0] {
			return fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("Unsupported audience %q: omit it or use %q.", a, defaultAudience[0]))
		}
	}
	return nil
}

// validateEventFilters bounds the work of the per-combination access check.
func validateEventFilters(filters []models.EventFilter) error {
	if len(filters) > MaxEventFilters {
		return fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("At most %d cloud event filters per request.", MaxEventFilters))
	}
	for _, f := range filters {
		if max(len(f.IDs), 1)*max(len(f.Tags), 1) > MaxIDTagCombinations {
			return fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("At most %d id/tag combinations per cloud event filter.", MaxIDTagCombinations))
		}
		if len(f.EventType) > MaxEventFieldLength || len(f.Source) > MaxEventFieldLength ||
			slices.ContainsFunc(f.IDs, tooLongEventField) || slices.ContainsFunc(f.Tags, tooLongEventField) {
			return fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("Cloud event type, source, ids and tags must be at most %d bytes each.", MaxEventFieldLength))
		}
	}
	return nil
}

func tooLongEventField(s string) bool {
	return len(s) > MaxEventFieldLength
}

// addDefaultIdentifiers update tokenReq.CloudEvents.Events so that if any cloud event identifiers are missing assume they want everything.
func addDefaultIdentifiers(tokenReq *access.AccessRequest) {
	for i := range tokenReq.EventFilters {
		ce := &tokenReq.EventFilters[i]
		if ce.EventType == "" {
			ce.EventType = tokenclaims.GlobalIdentifier
		}
		if ce.Source == "" {
			ce.Source = tokenclaims.GlobalIdentifier
		}
		if len(ce.IDs) == 0 {
			ce.IDs = []string{tokenclaims.GlobalIdentifier}
		}
		if len(ce.Tags) == 0 {
			ce.Tags = []string{tokenclaims.GlobalIdentifier}
		}
	}
}

func (t *TokenExchangeController) getPermissionsFromPrivileges(privileges []int64, contractAddress common.Address) ([]string, error) {
	privMap := tokenclaims.PrivilegeIDToName
	if contractAddress == t.contractAddressManufacturer {
		privMap = tokenclaims.ManufacturerPrivilegeIDToName
	}
	permNames := make([]string, len(privileges))
	unknownPrivs := make([]int64, 0)
	for i, privID := range privileges {
		permName, exists := privMap[privID]
		if !exists {
			// If we don't have a mapping for this privilege ID, consider it missing
			unknownPrivs = append(unknownPrivs, privID)
			continue
		}
		permNames[i] = permName
	}

	if len(unknownPrivs) > 0 {
		return nil, richerrors.Error{
			Code:        http.StatusBadRequest,
			Err:         fmt.Errorf("unknown privileges %v", unknownPrivs),
			ExternalMsg: fmt.Sprintf("unknown privileges %v", unknownPrivs),
		}
	}
	return permNames, nil
}

func assetDIDFromTokenReq(tokenReq *TokenRequest, chainID uint64) (models.AssetDID, error) {
	if tokenReq.Asset != "" {
		assetDID, err := models.DecodeAssetDID(tokenReq.Asset)
		if err != nil {
			return nil, fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("Invalid asset DID %q: %v.", tokenReq.Asset, err))
		}
		// Permissions are read from the SACD contract on this chain only, so a
		// DID naming another chain would get a token for an asset nobody checked.
		if assetDID.GetChainID() != chainID {
			return nil, fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("Asset DID %q is on chain %d; this service handles chain %d.", tokenReq.Asset, assetDID.GetChainID(), chainID))
		}
		return assetDID, nil
	}
	if !common.IsHexAddress(tokenReq.NFTContractAddress) {
		return nil, fiber.NewError(fiber.StatusBadRequest, fmt.Sprintf("Invalid NFT contract address %q.", tokenReq.NFTContractAddress))
	}
	return models.ERC721Asset{
		ERC721DID: cloudevent.ERC721DID{
			ChainID:         chainID,
			ContractAddress: common.HexToAddress(tokenReq.NFTContractAddress),
			TokenID:         big.NewInt(tokenReq.TokenID),
		},
	}, nil
}
