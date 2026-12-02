/**
 * Mainnet values of the Mew Names V6 registry. They are public on chain:
 * the registry NFT is held by the registrar box, and both trees are the
 * scripts of the registrar and of every name record.
 */
import registrar from '../contracts/ergo-name-registrar-v6.json';
import record from '../contracts/ergo-name-record-v3.json';

/** NFT held by the one canonical Registrar V6 box on mainnet. The registrar's ErgoTree names it. */
export const MAINNET_REGISTRY_NFT_ID = '741b10bf6847e4272f11326466273ac974fb1d36473ed86e747836e4893a553e';

/** Registrar V6 ErgoTree. */
export const REGISTRAR_TREE: string = registrar.ergoTree;

/** Name Record V3 ErgoTree: every V6 name lives in a box with this script. */
export const RECORD_TREE: string = record.ergoTree;

/** After expiry the owner may still renew for this many blocks (~90 days); then the name is released. */
export const RELEASE_GRACE_BLOCKS = 64_800;

/**
 * Fixed in Name Record V3: a valid record never expires more than this many
 * blocks after its box was created. A record beyond it can only come from a
 * storage-rent spend; it does not resolve and Registrar V6 treats it as released.
 */
export const MAX_EXPIRY_AHEAD = 789_840;
