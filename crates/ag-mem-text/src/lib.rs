pub mod cmd_classifier;
pub mod concept_graph;
pub mod learned_vocab;
pub mod prompt_denoise;
pub mod security;
pub mod synonyms;
pub mod tokenizer;

pub use cmd_classifier::{classify_command, CommandClassification};
pub use concept_graph::{expand_concepts, expand_concepts_by_slot, ConceptExpansion};
pub use learned_vocab::{
    validate_cjk_compound_candidate, LearnedVocabSnapshot, LEARNED_ALIAS_WEIGHT,
    MAX_ACTIVE_LEARNED_VOCAB,
};
pub use prompt_denoise::{
    compute_cjk_ratio, extract_path_hints, preprocess_natural_prompt, DenoisedPrompt,
};
pub use security::{
    clip_escaped_safe, clip_utf8_safe, contains_secret, detect_secrets, escape_card_field,
    is_secret_path, might_contain_secret_fast, redact_secrets, scrub_text,
    strip_invisible_and_bidi, tier1_rule_count, SecretFinding, TIER2_ENTROPY_THRESHOLD,
};
pub use synonyms::{
    compile_synonym_atom, PhraseSlot, SynonymAtom, SynonymSlotExpansion, SynonymsStore,
};
pub use tokenizer::{
    build_dedup_sig_blob, build_term_sig_blob, char_trigrams, decode_dedup_sig_blob,
    decode_term_sig_blob, dedup_jaccard, fnv1a_64, fts_match_terms, is_cjk, is_in_zh_lexicon,
    is_soft_generic_token, is_zh_stop_word, lemmatize_en, strip_leading_slash_commands,
    tokenize_cjk_primary_clause, tokenize_query, tokenize_query_ranked, tokenize_query_slots,
    tokenize_text, DedupSig, QueryTokenKind, QueryTokenSlot, TermSigEntry, FIELD_ALIAS,
    FIELD_CORE, FIELD_DETAIL, ZH_LEXICON_MAX_CHARS,
};
