use crate::cursor::{ByteCursor, ParseError};
use crate::model::{DecodedField, FieldSpan, ParsedMetadata, ProtocolLayer, TlsSummary};

/// Attempt to parse TLS records from a TCP payload. Returns `true` if a valid TLS record
/// prefix was recognized. Encrypted application data is explicitly labeled as encrypted.
pub fn try_parse_tls<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> bool {
    let preview = cursor.remaining_slice();
    if preview.len() < 5 {
        return false;
    }
    if !is_tls_record_header(preview) {
        return false;
    }

    let layer_start = cursor.offset();
    let mut fields = Vec::new();
    let mut summary_parts = Vec::new();
    let mut tls_summary = TlsSummary {
        record_version: tls_version_name(u16::from_be_bytes([preview[1], preview[2]])).to_string(),
        negotiated_or_offered_version: None,
        handshake_type: None,
        sni: None,
        alpn: Vec::new(),
        cipher_suites: Vec::new(),
        has_encrypted_application_data: false,
    };

    let mut parsed_any = false;
    while cursor.remaining() >= 5 && is_tls_record_header(cursor.remaining_slice()) {
        let rec_start = cursor.offset();
        let Ok((content_type, ct_span)) = cursor.read_u8("TLS content type") else {
            break;
        };
        let Ok((ver, ver_span)) = cursor.read_u16_be("TLS record version") else {
            break;
        };
        let Ok((rec_len, len_span)) = cursor.read_u16_be("TLS record length") else {
            break;
        };

        let available = cursor.remaining();
        let body_len = (rec_len as usize).min(available);
        let truncated = (rec_len as usize) > available;
        if truncated {
            meta.warnings.push(format!(
                "TLS record truncated in capture: expected {rec_len} bytes, got {available}"
            ));
        }

        let Ok(mut body_cursor) = cursor.take_subslice(body_len, "TLS record body") else {
            break;
        };
        parsed_any = true;
        let rec_end = cursor.offset();

        let ct_name = content_type_name(content_type);
        let ver_str = tls_version_name(ver);

        let mut rec_children = vec![
            DecodedField::new(
                "Content Type",
                format!("{ct_name} ({content_type})"),
                Some(ct_span),
            ),
            DecodedField::new(
                "Legacy Record Version",
                format!("{ver_str} (0x{ver:04x})"),
                Some(ver_span),
            ),
            DecodedField::new("Length", rec_len.to_string(), Some(len_span)),
        ];

        match content_type {
            23 => {
                // Application Data: ALWAYS encrypted, never guess or inspect contents.
                tls_summary.has_encrypted_application_data = true;
                meta.is_encrypted = true;
                rec_children.push(DecodedField::new(
                    "Application Data",
                    format!("Encrypted Application Data ({body_len} bytes, opaque)"),
                    Some(body_cursor.remaining_span()),
                ));
                summary_parts.push("Application Data (Encrypted)".to_string());
            }
            20 => {
                summary_parts.push("Change Cipher Spec".to_string());
            }
            21 => {
                if body_len >= 2 {
                    let level = body_cursor.remaining_slice()[0];
                    let desc = body_cursor.remaining_slice()[1];
                    rec_children.push(DecodedField::new(
                        "Alert",
                        format!("Level={level}, Description={desc}"),
                        Some(body_cursor.remaining_span()),
                    ));
                    summary_parts.push(format!("Alert ({level}/{desc})"));
                } else {
                    summary_parts.push("Alert (Encrypted)".to_string());
                }
            }
            22 => {
                if let Err(err) = parse_handshake(
                    &mut body_cursor,
                    &mut rec_children,
                    &mut tls_summary,
                    &mut summary_parts,
                ) {
                    meta.warnings
                        .push(format!("TLS handshake parse note: {err}"));
                    if summary_parts.is_empty() {
                        summary_parts.push("Handshake (Encrypted or Fragmented)".to_string());
                    }
                }
            }
            _ => {}
        }

        fields.push(DecodedField::with_children(
            format!("TLS Record: {ct_name}"),
            format!("{ver_str}, {rec_len} bytes"),
            Some(FieldSpan::new(rec_start, rec_end)),
            rec_children,
        ));
    }

    if !parsed_any {
        return false;
    }

    let proto = tls_summary
        .negotiated_or_offered_version
        .clone()
        .unwrap_or_else(|| "TLS".to_string());
    let summary = if let Some(sni) = &tls_summary.sni {
        format!("{}, SNI={sni}", summary_parts.join(", "))
    } else if summary_parts.is_empty() {
        "TLS Record".to_string()
    } else {
        summary_parts.join(", ")
    };

    meta.top_protocol = proto;
    meta.info = summary.clone();
    meta.tls = Some(tls_summary);

    layers.push(ProtocolLayer {
        name: "Transport Layer Security".to_string(),
        short_name: "TLS".to_string(),
        summary,
        span: FieldSpan::new(layer_start, cursor.offset()),
        fields,
    });

    true
}

fn parse_handshake<'a>(
    cursor: &mut ByteCursor<'a>,
    rec_children: &mut Vec<DecodedField>,
    tls_summary: &mut TlsSummary,
    summary_parts: &mut Vec<String>,
) -> Result<(), ParseError> {
    if cursor.remaining() < 4 {
        return Err(ParseError::Truncated {
            context: "TLS handshake header",
            needed: 4,
            available: cursor.remaining(),
            offset: cursor.offset(),
        });
    }
    let (hs_type, hs_type_span) = cursor.read_u8("TLS handshake type")?;
    let (len_bytes, hs_len_span) = cursor.read_array::<3>("TLS handshake length")?;
    let hs_len =
        ((len_bytes[0] as usize) << 16) | ((len_bytes[1] as usize) << 8) | (len_bytes[2] as usize);

    let hs_name = match hs_type {
        1 => "Client Hello",
        2 => "Server Hello",
        11 => "Certificate",
        12 => "Server Key Exchange",
        14 => "Server Hello Done",
        16 => "Client Key Exchange",
        20 => "Finished",
        _ => "Encrypted / Other Handshake Message",
    };

    // Guard against encrypted handshake payloads (TLS 1.3 encrypts everything after ServerHello).
    if hs_type != 1
        && hs_type != 2
        && hs_type != 11
        && hs_type != 12
        && hs_type != 14
        && hs_type != 16
    {
        rec_children.push(DecodedField::new(
            "Handshake",
            format!("{hs_name} (likely encrypted TLS 1.3 handshake)"),
            Some(FieldSpan::new(hs_type_span.start, cursor.end())),
        ));
        summary_parts.push(hs_name.to_string());
        return Ok(());
    }

    tls_summary.handshake_type = Some(hs_name.to_string());
    summary_parts.push(hs_name.to_string());

    let mut hs_fields = vec![
        DecodedField::new(
            "Handshake Type",
            format!("{hs_name} ({hs_type})"),
            Some(hs_type_span),
        ),
        DecodedField::new("Length", hs_len.to_string(), Some(hs_len_span)),
    ];

    let available = cursor.remaining();
    let mut body = cursor.take_subslice(hs_len.min(available), "TLS handshake body")?;

    if hs_type == 1 {
        parse_client_hello(&mut body, &mut hs_fields, tls_summary)?;
    } else if hs_type == 2 {
        parse_server_hello(&mut body, &mut hs_fields, tls_summary)?;
    }

    rec_children.push(DecodedField::with_children(
        format!("Handshake Protocol: {hs_name}"),
        format!("{hs_len} bytes"),
        Some(FieldSpan::new(hs_type_span.start, cursor.offset())),
        hs_fields,
    ));
    Ok(())
}

fn parse_client_hello<'a>(
    cursor: &mut ByteCursor<'a>,
    fields: &mut Vec<DecodedField>,
    tls_summary: &mut TlsSummary,
) -> Result<(), ParseError> {
    let (client_ver, ver_span) = cursor.read_u16_be("ClientHello version")?;
    tls_summary.negotiated_or_offered_version = Some(tls_version_name(client_ver).to_string());
    fields.push(DecodedField::new(
        "Client Version",
        format!("{} (0x{client_ver:04x})", tls_version_name(client_ver)),
        Some(ver_span),
    ));

    let (_random, rand_span) = cursor.read_array::<32>("ClientHello random")?;
    fields.push(DecodedField::new("Random", "32 bytes", Some(rand_span)));

    let (sid_len, sid_span) = cursor.read_u8("ClientHello session ID len")?;
    let _ = cursor.skip(sid_len as usize, "ClientHello session ID")?;
    fields.push(DecodedField::new(
        "Session ID Length",
        sid_len.to_string(),
        Some(sid_span),
    ));

    let (cs_len, cs_len_span) = cursor.read_u16_be("ClientHello cipher suites len")?;
    let (cs_bytes, cs_span) = cursor.read_slice(cs_len as usize, "ClientHello cipher suites")?;
    let mut suites = Vec::new();
    for pair in cs_bytes.as_chunks::<2>().0 {
        let code = u16::from_be_bytes(*pair);
        suites.push(cipher_suite_name(code));
    }
    tls_summary.cipher_suites = suites.clone();
    fields.push(DecodedField::new(
        "Cipher Suites",
        format!(
            "{} suites (first: {})",
            suites.len(),
            suites.first().map(String::as_str).unwrap_or("-")
        ),
        Some(FieldSpan::new(cs_len_span.start, cs_span.end)),
    ));

    let (comp_len, _) = cursor.read_u8("ClientHello compression methods len")?;
    let _ = cursor.skip(comp_len as usize, "ClientHello compression methods")?;

    if cursor.remaining() >= 2 {
        let (ext_total_len, _) = cursor.read_u16_be("ClientHello extensions len")?;
        let ext_slice_len = (ext_total_len as usize).min(cursor.remaining());
        let mut ext_cursor = cursor.take_subslice(ext_slice_len, "ClientHello extensions")?;
        parse_tls_extensions(&mut ext_cursor, fields, tls_summary, true)?;
    }
    Ok(())
}

fn parse_server_hello<'a>(
    cursor: &mut ByteCursor<'a>,
    fields: &mut Vec<DecodedField>,
    tls_summary: &mut TlsSummary,
) -> Result<(), ParseError> {
    let (server_ver, ver_span) = cursor.read_u16_be("ServerHello version")?;
    tls_summary.negotiated_or_offered_version = Some(tls_version_name(server_ver).to_string());
    fields.push(DecodedField::new(
        "Server Version",
        format!("{} (0x{server_ver:04x})", tls_version_name(server_ver)),
        Some(ver_span),
    ));

    let (_random, rand_span) = cursor.read_array::<32>("ServerHello random")?;
    fields.push(DecodedField::new("Random", "32 bytes", Some(rand_span)));

    let (sid_len, _) = cursor.read_u8("ServerHello session ID len")?;
    let _ = cursor.skip(sid_len as usize, "ServerHello session ID")?;

    let (cs_code, cs_span) = cursor.read_u16_be("ServerHello cipher suite")?;
    let cs_name = cipher_suite_name(cs_code);
    tls_summary.cipher_suites = vec![cs_name.clone()];
    fields.push(DecodedField::new("Cipher Suite", cs_name, Some(cs_span)));

    let (_comp, _) = cursor.read_u8("ServerHello compression")?;
    if cursor.remaining() >= 2 {
        let (ext_total_len, _) = cursor.read_u16_be("ServerHello extensions len")?;
        let ext_slice_len = (ext_total_len as usize).min(cursor.remaining());
        let mut ext_cursor = cursor.take_subslice(ext_slice_len, "ServerHello extensions")?;
        parse_tls_extensions(&mut ext_cursor, fields, tls_summary, false)?;
    }
    Ok(())
}

fn parse_tls_extensions<'a>(
    cursor: &mut ByteCursor<'a>,
    fields: &mut Vec<DecodedField>,
    tls_summary: &mut TlsSummary,
    is_client: bool,
) -> Result<(), ParseError> {
    while cursor.remaining() >= 4 {
        let ext_start = cursor.offset();
        let (ext_type, _) = cursor.read_u16_be("TLS extension type")?;
        let (ext_len, _) = cursor.read_u16_be("TLS extension length")?;
        let body_len = (ext_len as usize).min(cursor.remaining());
        let mut ext_body = cursor.take_subslice(body_len, "TLS extension body")?;
        let ext_span = FieldSpan::new(ext_start, cursor.offset());

        match ext_type {
            0x0000 => {
                // Server Name Indication (SNI)
                if ext_body.remaining() >= 5 {
                    let (_list_len, _) = ext_body.read_u16_be("SNI list len")?;
                    let (name_type, _) = ext_body.read_u8("SNI type")?;
                    let (name_len, _) = ext_body.read_u16_be("SNI name len")?;
                    if name_type == 0
                        && let Ok((name_bytes, name_span)) =
                            ext_body.read_slice(name_len as usize, "SNI hostname")
                    {
                        let sni = String::from_utf8_lossy(name_bytes).into_owned();
                        tls_summary.sni = Some(sni.clone());
                        fields.push(DecodedField::new(
                            "Extension: server_name (SNI)",
                            sni,
                            Some(name_span),
                        ));
                        continue;
                    }
                }
                fields.push(DecodedField::new(
                    "Extension: server_name",
                    format!("{body_len} bytes"),
                    Some(ext_span),
                ));
            }
            0x0010 => {
                // ALPN
                let mut protos = Vec::new();
                if ext_body.remaining() >= 2 {
                    let (_alpn_len, _) = ext_body.read_u16_be("ALPN list len")?;
                    while ext_body.remaining() >= 1 {
                        let (plen, _) = ext_body.read_u8("ALPN proto len")?;
                        if let Ok((pbytes, _)) = ext_body.read_slice(plen as usize, "ALPN proto") {
                            protos.push(String::from_utf8_lossy(pbytes).into_owned());
                        } else {
                            break;
                        }
                    }
                }
                tls_summary.alpn = protos.clone();
                fields.push(DecodedField::new(
                    "Extension: ALPN",
                    protos.join(", "),
                    Some(ext_span),
                ));
            }
            0x002b => {
                // supported_versions
                let mut best = None;
                if is_client && ext_body.remaining() >= 1 {
                    let (_list_len, _) = ext_body.read_u8("supported_versions len")?;
                    while ext_body.remaining() >= 2 {
                        if let Ok((v, _)) = ext_body.read_u16_be("supported_version") {
                            if v == 0x0304 {
                                best = Some("TLSv1.3".to_string());
                            } else if v == 0x0303 && best.is_none() {
                                best = Some("TLSv1.2".to_string());
                            }
                        }
                    }
                } else if !is_client && ext_body.remaining() >= 2 {
                    let (v, _) = ext_body.read_u16_be("selected_version")?;
                    best = Some(tls_version_name(v).to_string());
                }
                if let Some(ver) = best {
                    tls_summary.negotiated_or_offered_version = Some(ver.clone());
                    fields.push(DecodedField::new(
                        "Extension: supported_versions",
                        ver,
                        Some(ext_span),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_tls_record_header(data: &[u8]) -> bool {
    if data.len() < 5 {
        return false;
    }
    let ct = data[0];
    let ver = u16::from_be_bytes([data[1], data[2]]);
    let len = u16::from_be_bytes([data[3], data[4]]);
    matches!(ct, 20..=23) && matches!(ver, 0x0300..=0x0304) && len > 0 && len <= 16_640
}

fn content_type_name(ct: u8) -> &'static str {
    match ct {
        20 => "Change Cipher Spec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        _ => "Unknown",
    }
}

fn tls_version_name(ver: u16) -> &'static str {
    match ver {
        0x0300 => "SSL 3.0",
        0x0301 => "TLSv1.0",
        0x0302 => "TLSv1.1",
        0x0303 => "TLSv1.2",
        0x0304 => "TLSv1.3",
        _ => "Unknown",
    }
}

fn cipher_suite_name(code: u16) -> String {
    match code {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        other => return format!("0x{other:04x}"),
    }
    .to_string()
}
