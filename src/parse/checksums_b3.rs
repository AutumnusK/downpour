//! Parser for the single-digest `CHECKSUMS.b3` payload.

use super::{ParseError, ParseErrorKind};

/// Parses a `CHECKSUMS.b3` payload into a BLAKE3-256 digest.
///
/// The payload must contain exactly 64 ASCII hexadecimal characters followed
/// by no terminator, one LF, or one CRLF. Hexadecimal input is normalized to
/// lowercase byte values. BOMs, whitespace, filenames, extra lines, and bare CR
/// are rejected.
pub(crate) fn parse_checksums_b3(input: &[u8]) -> Result<[u8; 32], ParseError> {
    if !(64..=66).contains(&input.len()) {
        return Err(error(ParseErrorKind::InvalidChecksumsB3Length));
    }

    let digest = &input[..64];
    let ending = &input[64..];
    match ending {
        [] | [b'\n'] | [b'\r', b'\n'] => {}
        [b'\r'] => return Err(error(ParseErrorKind::InvalidChecksumsB3LineEnding)),
        _ if ending.contains(&b'\r') || ending.contains(&b'\n') => {
            return Err(error(ParseErrorKind::InvalidChecksumsB3LineEnding));
        }
        _ => return Err(error(ParseErrorKind::InvalidChecksumsB3Length)),
    }

    let mut output = [0_u8; 32];
    for (index, pair) in digest.as_chunks::<2>().0.iter().enumerate() {
        let high =
            decode_hex(pair[0]).ok_or_else(|| error(ParseErrorKind::InvalidChecksumsB3Hex))?;
        let low =
            decode_hex(pair[1]).ok_or_else(|| error(ParseErrorKind::InvalidChecksumsB3Hex))?;
        output[index] = (high << 4) | low;
    }

    Ok(output)
}

const fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const fn error(kind: ParseErrorKind) -> ParseError {
    ParseError::new(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_BLAKE3_LOWER: &str =
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    const EMPTY_BLAKE3_UPPER: &str =
        "AF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262";
    const EMPTY_BLAKE3_BYTES: [u8; 32] = [
        0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9,
        0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f,
        0x32, 0x62,
    ];

    fn assert_kind(input: &[u8], expected: ParseErrorKind) {
        let error = parse_checksums_b3(input).unwrap_err();
        assert_eq!(error.kind(), expected);
    }

    #[test]
    fn parses_bare_lowercase_and_uppercase_digests() {
        assert_eq!(
            parse_checksums_b3(EMPTY_BLAKE3_LOWER.as_bytes()).unwrap(),
            EMPTY_BLAKE3_BYTES
        );
        assert_eq!(
            parse_checksums_b3(EMPTY_BLAKE3_UPPER.as_bytes()).unwrap(),
            EMPTY_BLAKE3_BYTES
        );
    }

    #[test]
    fn accepts_one_lf_or_crlf() {
        let mut with_lf = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        with_lf.push(b'\n');
        assert_eq!(parse_checksums_b3(&with_lf).unwrap(), EMPTY_BLAKE3_BYTES);

        let mut with_crlf = EMPTY_BLAKE3_UPPER.as_bytes().to_vec();
        with_crlf.extend_from_slice(b"\r\n");
        assert_eq!(parse_checksums_b3(&with_crlf).unwrap(), EMPTY_BLAKE3_BYTES);
    }

    #[test]
    fn parses_mixed_case_and_leading_zero_nibbles() {
        let mixed = b"aF1349B9f5F9a1A6A0404Dea36DcC9499bCb25C9aDc112b7cC9A93cAe41f3262";
        assert_eq!(parse_checksums_b3(mixed).unwrap(), EMPTY_BLAKE3_BYTES);

        let pattern = b"00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";
        let expected = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff,
        ];
        assert_eq!(parse_checksums_b3(pattern).unwrap(), expected);
    }

    #[test]
    fn rejects_wrong_lengths() {
        for input in [
            b"".as_slice(),
            b"af1349b9".as_slice(),
            b"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f326".as_slice(),
            b"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f32620".as_slice(),
            b"\xef\xbb\xbfaf1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
                .as_slice(),
        ] {
            assert_kind(input, ParseErrorKind::InvalidChecksumsB3Length);
        }
    }

    #[test]
    fn rejects_spaces_filenames_and_extra_lines() {
        let mut trailing_space = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        trailing_space.push(b' ');
        assert_kind(&trailing_space, ParseErrorKind::InvalidChecksumsB3Length);

        let mut leading_space = vec![b' '];
        leading_space.extend_from_slice(EMPTY_BLAKE3_LOWER.as_bytes());
        assert_kind(&leading_space, ParseErrorKind::InvalidChecksumsB3Length);

        let mut with_filename = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        with_filename.extend_from_slice(b"  file.bin\n");
        assert_kind(&with_filename, ParseErrorKind::InvalidChecksumsB3Length);

        let mut two_lf = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        two_lf.extend_from_slice(b"\n\n");
        assert_kind(&two_lf, ParseErrorKind::InvalidChecksumsB3LineEnding);

        let mut extra_line = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        extra_line.extend_from_slice(b"\nsecond\n");
        assert_kind(&extra_line, ParseErrorKind::InvalidChecksumsB3Length);
    }

    #[test]
    fn rejects_bare_cr_and_malformed_endings() {
        let mut bare_cr = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        bare_cr.push(b'\r');
        assert_kind(&bare_cr, ParseErrorKind::InvalidChecksumsB3LineEnding);

        let mut reversed_crlf = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        reversed_crlf.extend_from_slice(b"\n\r");
        assert_kind(&reversed_crlf, ParseErrorKind::InvalidChecksumsB3LineEnding);

        let mut extra_lf_cr = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        extra_lf_cr.extend_from_slice(b"\n\r");
        assert_kind(&extra_lf_cr, ParseErrorKind::InvalidChecksumsB3LineEnding);
    }

    #[test]
    fn rejects_non_hex_bytes_and_non_ascii_input() {
        let mut invalid_ascii =
            *b"gF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262";
        assert_kind(&invalid_ascii, ParseErrorKind::InvalidChecksumsB3Hex);
        invalid_ascii[0] = b'/';
        assert_kind(&invalid_ascii, ParseErrorKind::InvalidChecksumsB3Hex);

        let mut non_ascii = vec![b'a'; 62];
        non_ascii.extend_from_slice("é".as_bytes());
        assert_eq!(non_ascii.len(), 64);
        assert_kind(&non_ascii, ParseErrorKind::InvalidChecksumsB3Hex);

        let arabic_digit = "٠".as_bytes();
        assert_kind(arabic_digit, ParseErrorKind::InvalidChecksumsB3Length);
    }

    #[test]
    fn rejects_trailing_junk_without_echoing_it() {
        let mut input = EMPTY_BLAKE3_LOWER.as_bytes().to_vec();
        input.extend_from_slice(b" secret");
        let error = parse_checksums_b3(&input).unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert_eq!(error.kind(), ParseErrorKind::InvalidChecksumsB3Length);
    }
}
