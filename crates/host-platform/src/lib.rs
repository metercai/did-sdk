//! Internal platform helpers for did-sdk Host identity.
//!
//! This crate isolates the small amount of Windows FFI needed to read SMBIOS and volume GUIDs.
//! The rest of did-sdk remains `unsafe`-free.

#![allow(unsafe_code)]

/// Read the SMBIOS Type 1 System UUID through `GetSystemFirmwareTable('RSMB')`.
///
/// Returns the canonical lower-case RFC 4122 string, converting the first three SMBIOS
/// fields from the little-endian representation required by the PC platform.
pub fn smbios_system_uuid() -> Result<String, String> {
    #[cfg(windows)]
    {
        return windows_impl::smbios_system_uuid();
    }
    #[cfg(not(windows))]
    {
        Err("SMBIOS firmware table is only available on Windows".into())
    }
}

/// Read the volume GUID for a Windows drive root such as `C:\`.
pub fn system_volume_guid(mount_point: &str) -> Result<String, String> {
    #[cfg(windows)]
    {
        return windows_impl::system_volume_guid(mount_point);
    }
    #[cfg(not(windows))]
    {
        let _ = mount_point;
        Err("volume GUID is only available on Windows".into())
    }
}

/// Parse a raw `GetSystemFirmwareTable('RSMB')` buffer and return the canonical Type 1 UUID.
pub fn parse_smbios_system_uuid(raw: &[u8]) -> Option<String> {
    if raw.len() < 8 {
        return None;
    }
    let table_length = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let end = 8usize.checked_add(table_length)?;
    if end > raw.len() {
        return None;
    }
    let table = &raw[8..end];
    let mut offset = 0usize;
    while offset + 4 <= table.len() {
        let structure_type = table[offset];
        let length = table[offset + 1] as usize;
        if length < 4 || offset + length > table.len() {
            return None;
        }
        if structure_type == 1 && length >= 0x18 {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&table[offset + 8..offset + 24]);
            uuid[0..4].reverse();
            uuid[4..6].reverse();
            uuid[6..8].reverse();
            if uuid.iter().all(|byte| *byte == 0) || uuid.iter().all(|byte| *byte == 0xff) {
                return None;
            }
            return Some(format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                uuid[0],
                uuid[1],
                uuid[2],
                uuid[3],
                uuid[4],
                uuid[5],
                uuid[6],
                uuid[7],
                uuid[8],
                uuid[9],
                uuid[10],
                uuid[11],
                uuid[12],
                uuid[13],
                uuid[14],
                uuid[15],
            ));
        }
        offset = skip_structure(table, offset, length)?;
    }
    None
}

fn skip_structure(table: &[u8], structure_start: usize, length: usize) -> Option<usize> {
    let mut offset = structure_start.checked_add(length)?;
    if offset > table.len() {
        return None;
    }
    loop {
        if offset >= table.len() {
            return None;
        }
        if table[offset] == 0 {
            offset += 1;
            if offset < table.len() && table[offset] == 0 {
                return Some(offset + 1);
            }
        } else {
            offset += 1;
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
    use windows_sys::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};

    pub fn smbios_system_uuid() -> Result<String, String> {
        // SAFETY: The first call queries the required buffer size with a null pointer.
        let required = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
        if required == 0 {
            return Err("GetSystemFirmwareTable returned no size".into());
        }
        let mut buffer = vec![0u8; required as usize];
        // SAFETY: `buffer` is writable for `buffer.len()` bytes and the call receives its exact
        // length. The returned size never exceeds the provided buffer on success.
        let written =
            unsafe { GetSystemFirmwareTable(RSMB, 0, buffer.as_mut_ptr(), buffer.len() as u32) };
        if written == 0 {
            return Err("GetSystemFirmwareTable failed".into());
        }
        if written > buffer.len() as u32 {
            return Err("GetSystemFirmwareTable returned an oversized result".into());
        }
        buffer.truncate(written as usize);
        super::parse_smbios_system_uuid(&buffer)
            .ok_or_else(|| "SMBIOS Type 1 UUID is unavailable".into())
    }

    pub fn system_volume_guid(mount_point: &str) -> Result<String, String> {
        let wide: Vec<u16> = mount_point.encode_utf16().chain([0]).collect();
        let mut buffer = vec![0u16; 64];
        // SAFETY: Both strings are null-terminated UTF-16 buffers; `buffer` can hold 64 UTF-16
        // code units as required by GetVolumeNameForVolumeMountPointW.
        let ok = unsafe {
            GetVolumeNameForVolumeMountPointW(
                wide.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        };
        if ok == 0 {
            return Err("GetVolumeNameForVolumeMountPointW failed".into());
        }
        let length = buffer
            .iter()
            .position(|unit| *unit == 0)
            .ok_or_else(|| "volume GUID is not null-terminated".to_string())?;
        String::from_utf16(&buffer[..length]).map_err(|_| "volume GUID is invalid UTF-16".into())
    }
}

#[cfg(test)]
mod tests {
    use super::parse_smbios_system_uuid;

    fn raw_smbios_with_uuid(uuid: [u8; 16]) -> Vec<u8> {
        let mut table = vec![1u8, 0x1b, 0, 0, 0, 0, 0, 0];
        table.extend_from_slice(&uuid);
        table.extend_from_slice(&[0, 0, 0]);
        table.extend_from_slice(&[0, 0]);
        let mut raw = vec![0u8, 2, 4, 0];
        raw.extend_from_slice(&(table.len() as u32).to_le_bytes());
        raw.extend_from_slice(&table);
        raw
    }

    #[test]
    fn smbios_uuid_is_converted_from_little_endian_fields() {
        let raw = raw_smbios_with_uuid([
            0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ]);
        assert_eq!(
            parse_smbios_system_uuid(&raw).expect("uuid"),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
    }

    #[test]
    fn smbios_placeholder_uuid_is_rejected() {
        assert!(parse_smbios_system_uuid(&raw_smbios_with_uuid([0u8; 16])).is_none());
        assert!(parse_smbios_system_uuid(&raw_smbios_with_uuid([0xffu8; 16])).is_none());
    }
}
