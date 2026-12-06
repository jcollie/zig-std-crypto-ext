// SPDX-FileCopyrightText: © Zig contributors
// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT
//
// Vendored from Zig 0.17.0's `lib/std/crypto/pcurves/p384/field.zig`, for P-521,
// which `std` does not have. What changed is listed at the top of the file's
// doc comment or beside the change.

const common = @import("common.zig");

const Field = common.Field;

pub const Fe = Field(.{
    .fiat = @import("p521_64.zig"),
    .field_order = 6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151,
    .field_bits = 521,
    .saturated_bits = 576,
    .encoded_length = 66,
});
