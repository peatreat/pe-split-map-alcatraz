use iced_x86::{Encoder, IcedError, MemoryOperand, code_asm::tr};

use crate::{PE64, heap::Heap, pe64::{mapper::{MappedBlock, Mapper}, translation::{self, Translation}}, psm_error::{PSMError, Result}};

pub struct TranslationBlock {
    translations: Vec<usize>
}

impl TranslationBlock {
    pub fn new() -> Self {
        TranslationBlock { translations: Vec::new() }
    }

    pub fn add_translation(&mut self, translation_index: usize) {
        self.translations.push(translation_index);
    }

    pub fn is_empty(&self) -> bool {
        self.translations.is_empty()
    }

    pub fn len(&self) -> u64 {
        self.translations.len() as u64
    }

    pub fn address(&self, all_translations: &mut [Translation]) -> Result<u64> {
        self.translations.first()
            .map(|t| all_translations[*t].mapped())
            .ok_or(PSMError::EmptyTranslationBlock)
    }

    pub fn buffer(&self, all_translations: &mut [Translation], assume_jumps_are_near: bool, next_block: Option<&TranslationBlock>) -> Result<Vec<u8>> {
        let mut data: Vec<u8> = Vec::new();

        for index in &self.translations {
            data.extend_from_slice(&all_translations[*index].buffer(assume_jumps_are_near)?);
        }

        if let Some(next_block_address) = next_block.and_then(|block| block.address(all_translations).ok()) {
            if assume_jumps_are_near {
                let mut jmp_buffer = [0u8; 5];
                jmp_buffer[0] = 0xE9;

                let next_rip = self.address(all_translations)? + self.byte_size(all_translations, assume_jumps_are_near)?;

                let rel_offset = Translation::get_rel_offset_near(next_block_address, next_rip)?;
                
                jmp_buffer[1..5].copy_from_slice(&(rel_offset as u32).to_le_bytes());
                data.extend_from_slice(&jmp_buffer);
            } else {
                let mut jmp_buffer = [0u8; 14];
                jmp_buffer[0] = 0xFF;
                jmp_buffer[1] = 0x25;

                jmp_buffer[6..14].copy_from_slice(&next_block_address.to_le_bytes());
                data.extend_from_slice(&jmp_buffer);
            }
        }

        Ok(data)
    }

    pub fn byte_size(&self, all_translations: &mut [Translation], assume_jumps_are_near: bool) -> Result<u64> {
        let mut total_size: u64 = self.translations.iter()
            .map(|t| 
                all_translations[*t].buffer_size(assume_jumps_are_near)
                .and_then(|size| Ok(size as u64))
                .map_err(PSMError::from)
            )
            .into_iter().collect::<Result<Vec<_>>>()?
            .iter().sum();
        
        // add extra space for abs jump to next block
        total_size += if assume_jumps_are_near { 5 } else { 14 };

        Ok(total_size)
    }

    pub fn reserve(&mut self, all_translations: &mut [Translation], heap: &mut Heap, alignment: u64, assume_jumps_are_near: bool) -> Result<()> {
        let total_size = self.byte_size(all_translations, assume_jumps_are_near)?;

        let reserved_va = heap.reserve(total_size as u64, alignment)?;
        let mut offset = 0u64;

        for index in &self.translations {
            let translation = &mut all_translations[*index];
            *translation.mapped_mut() = reserved_va + offset;
            // Compute the length without encoding unresolved branch targets:
            // the real encoding happens in `buffer()` after all blocks have
            // been resolved to their mapped addresses.
            offset += translation.buffer_size(assume_jumps_are_near)? as u64;
        }

        Ok(())
    }

    pub fn resolve(&mut self, pe: &PE64, all_translations: &mut [Translation], symbols: &[(std::ops::Range<usize>, MappedBlock)]) -> Result<()> {
        for index in &self.translations {
            if let Some(rel_op_rva) = &all_translations[*index].rel_op_rva() {
                let rel_op_ip = Translation::translate_rva_to_mapped(&pe, &all_translations, symbols, *rel_op_rva)?;
                all_translations[*index].resolve(rel_op_ip);
            }
        }

        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        heap::{Heap, HeapPage},
        pe64::translation::{jcc::JCCTranslation, near::NearTranslation},
    };
    use iced_x86::{Decoder, DecoderOptions};

    fn reserve_at_high_address(translation: Translation) {
        let mut translations = vec![translation];
        let mut block = TranslationBlock::new();
        block.add_translation(0);
        let mut heap = Heap::new(vec![HeapPage::new(0x7FF700000000, 0x7FF700001000)]);
        block
            .reserve(&mut translations, &mut heap, 0x10, true)
            .expect("unresolved branch target must not be encoded while measuring size");
        assert_eq!(translations[0].mapped(), 0x7FF700000000);
    }

    #[test]
    fn near_branch_reserve_uses_size_not_unresolved_target() {
        // jmp rel32 at RVA 0x1000 -> target RVA 0x1D6F
        let mut decoder = Decoder::with_ip(
            64,
            &[0xE9, 0x6A, 0x0D, 0x00, 0x00],
            0x1000,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        reserve_at_high_address(Translation::Near(NearTranslation::new(instruction)));
    }

    #[test]
    fn jcc_reserve_uses_size_not_unresolved_target() {
        // jne rel32 at RVA 0x1000 -> target RVA 0x1D70
        let mut decoder = Decoder::with_ip(
            64,
            &[0x0F, 0x85, 0x6A, 0x0D, 0x00, 0x00],
            0x1000,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        reserve_at_high_address(Translation::Jcc(JCCTranslation::new(instruction).unwrap()));
    }
}
