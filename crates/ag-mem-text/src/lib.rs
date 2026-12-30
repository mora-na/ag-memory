pub mod cmd_classifier;
pub mod concept_graph;
pub mod module_scope;
pub mod path_extract;
pub mod rule_corpus;
pub mod security;
pub mod synonyms;
pub mod tokenizer;

pub use cmd_classifier::{analyze_command, classify_command, CommandAnalysis, CommandClassification, TechStack};
pub use concept_graph::{expand_concepts, expand_concepts_by_slot, ConceptExpansion};
pub use module_scope::{
    assign_module_scopes, derive_path_module, module_scope_prefix_bounds,
    normalize_module_scope_query, ModuleScopeAssignment, MAX_SCOPES_PER_MEMORY,
    SCOPE_CROSS_MODULE, SCOPE_GLOBAL, SCOPE_PROJECT,
};
pub use path_extract::extract_explicit_paths_from_text;
pub use rule_corpus::{RuleCorpus, RuleShadowCheck};
pub use security::{
    clip_escaped_safe, clip_utf8_bytes_safe, clip_utf8_safe, contains_secret, detect_secrets,
    escape_card_field, is_secret_path, might_contain_secret_fast, redact_secrets,
    redact_secrets_bytes, scrub_text, strip_invisible_and_bidi, tier1_rule_count, SecretFinding,
    TIER2_ENTROPY_THRESHOLD,
};
pub use synonyms::{
    compile_synonym_atom, PhraseSlot, SynonymAtom, SynonymSlotExpansion, SynonymsStore,
};
pub use tokenizer::{
    build_dedup_sig_blob, build_term_sig_blob, char_trigrams, decode_dedup_sig_blob,
    decode_term_sig_blob, dedup_jaccard, fnv1a_64, fts_match_terms, fts_oov_pair_expr, is_cjk,
    is_in_zh_lexicon, is_soft_generic_token, is_zh_stop_word, lemmatize_en,
    strip_leading_slash_commands, tokenize_cjk_primary_clause, tokenize_query,
    tokenize_query_ranked, tokenize_query_slots, tokenize_text, DedupSig, QueryTokenKind,
    QueryTokenSlot, TermSigEntry, FIELD_ALIAS, FIELD_CORE, FIELD_DETAIL, ZH_LEXICON_MAX_CHARS,
};
