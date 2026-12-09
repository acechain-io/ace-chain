//! Well-known `kind` / content-type labels for ACE NFT items.
//!
//! Stored in the NFT item `kind` field (≤ 32 bytes). Encrypted NFTs SHOULD set
//! an explicit type so wallets can render the right viewer (image / video /
//! message / contact / file / pdf / …).

/// Contact card / vCard received from someone else.
pub const CONTENT_TYPE_CONTACT: &str = "contact";
/// Alias accepted for contact cards.
pub const CONTENT_TYPE_CONTACT_CARD: &str = "contact_card";
/// Holder's own versioned profile NFT (`ace://profile/<id>/vN`).
pub const CONTENT_TYPE_PROFILE: &str = "profile";
/// Sealed text / credential message.
pub const CONTENT_TYPE_MESSAGE: &str = "message";
/// Sealed image bytes (or image envelope).
pub const CONTENT_TYPE_IMAGE: &str = "image";
/// Sealed video bytes (or video envelope).
pub const CONTENT_TYPE_VIDEO: &str = "video";
/// Sealed PDF document.
pub const CONTENT_TYPE_PDF: &str = "pdf";
/// Generic sealed file / attachment.
pub const CONTENT_TYPE_FILE: &str = "file";
/// Passphrase-sealed VA-DAR SA2 recovery blob (not a user-facing file).
pub const CONTENT_TYPE_VADAR_SA2: &str = "vadar-sa2";
/// Encrypted verifiable presentation (selective disclosure to a contact).
pub const CONTENT_TYPE_VC_PRESENTATION: &str = "vc-presentation";
/// Encrypted verifiable credential issued to its holder by a trusted issuer.
pub const CONTENT_TYPE_VC_CREDENTIAL: &str = "vc-credential";
/// Unspecified / legacy.
pub const CONTENT_TYPE_OTHER: &str = "other";

/// Normalize a caller-supplied kind into a canonical content-type label.
pub fn normalize_content_type(kind: &str) -> &'static str {
    match kind.trim().to_ascii_lowercase().as_str() {
        "contact" | "contact_card" | "vcard" => CONTENT_TYPE_CONTACT,
        "profile" | "profile_card" | "ace-profile" => CONTENT_TYPE_PROFILE,
        "message" | "msg" | "text" => CONTENT_TYPE_MESSAGE,
        "image" | "img" | "png" | "jpeg" | "jpg" | "gif" | "webp" => CONTENT_TYPE_IMAGE,
        "video" | "mp4" | "webm" => CONTENT_TYPE_VIDEO,
        "pdf" | "application/pdf" => CONTENT_TYPE_PDF,
        "file" | "attachment" | "blob" => CONTENT_TYPE_FILE,
        "vadar-sa2" | "vadar" | "recovery" => CONTENT_TYPE_VADAR_SA2,
        "vc-presentation" | "vc_presentation" | "ace.vc.presentation" | "presentation" => {
            CONTENT_TYPE_VC_PRESENTATION
        }
        "vc-credential" | "vc_credential" | "ace.vc.credential" => CONTENT_TYPE_VC_CREDENTIAL,
        "" => CONTENT_TYPE_OTHER,
        _ => CONTENT_TYPE_OTHER,
    }
}

/// Prefer URI when a self-profile was minted with the older `contact` kind.
pub fn infer_content_type(kind: &str, uri: &str) -> &'static str {
    let uri = uri.trim().to_ascii_lowercase();
    if uri.starts_with("ace://profile/") {
        return CONTENT_TYPE_PROFILE;
    }
    normalize_content_type(kind)
}

/// Human-readable label for UI.
pub fn content_type_label(kind: &str) -> &'static str {
    match normalize_content_type(kind) {
        CONTENT_TYPE_CONTACT => "Contact",
        CONTENT_TYPE_PROFILE => "Profile",
        CONTENT_TYPE_MESSAGE => "Message",
        CONTENT_TYPE_IMAGE => "Image",
        CONTENT_TYPE_VIDEO => "Video",
        CONTENT_TYPE_PDF => "PDF",
        CONTENT_TYPE_FILE => "File",
        CONTENT_TYPE_VADAR_SA2 => "Recovery",
        CONTENT_TYPE_VC_PRESENTATION => "Credential",
        CONTENT_TYPE_VC_CREDENTIAL => "Issued credential",
        _ => "Other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_aliases() {
        assert_eq!(normalize_content_type("contact_card"), CONTENT_TYPE_CONTACT);
        assert_eq!(normalize_content_type("profile"), CONTENT_TYPE_PROFILE);
        assert_eq!(
            infer_content_type("contact", "ace://profile/abcd/v2"),
            CONTENT_TYPE_PROFILE
        );
        assert_eq!(
            infer_content_type("contact", "ace://contact/abcd"),
            CONTENT_TYPE_CONTACT
        );
        assert_eq!(content_type_label("profile"), "Profile");
        assert_eq!(
            normalize_content_type("vc_credential"),
            CONTENT_TYPE_VC_CREDENTIAL
        );
        assert_eq!(normalize_content_type("MSG"), CONTENT_TYPE_MESSAGE);
        assert_eq!(normalize_content_type("application/pdf"), CONTENT_TYPE_PDF);
        assert_eq!(normalize_content_type("vadar-sa2"), CONTENT_TYPE_VADAR_SA2);
        assert_eq!(
            normalize_content_type("ace.vc.presentation"),
            CONTENT_TYPE_VC_PRESENTATION
        );
    }
}
