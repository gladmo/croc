//! Word list used to generate memorable, human-readable code phrases.

use rand::Rng;

/// A curated list of short, unambiguous English words.
const WORDS: &[&str] = &[
    "able", "acid", "aged", "also", "area", "army", "away", "baby", "back", "ball",
    "band", "bank", "base", "bath", "bear", "beat", "been", "bell", "best", "bird",
    "blow", "blue", "boat", "body", "bomb", "bond", "bone", "book", "born", "both",
    "bowl", "bulk", "burn", "busy", "call", "calm", "came", "camp", "card", "care",
    "cart", "case", "cash", "cast", "cave", "cell", "chat", "chip", "city", "clap",
    "clay", "clip", "club", "coal", "coat", "code", "coil", "cold", "come", "cook",
    "cool", "cope", "copy", "core", "corn", "cost", "coup", "crew", "crop", "cube",
    "cure", "cute", "dark", "data", "date", "dawn", "days", "dead", "deal", "dear",
    "debt", "deed", "deep", "deny", "desk", "dial", "diet", "disc", "disk", "dive",
    "dock", "does", "door", "dose", "down", "draw", "drew", "drop", "drug", "drum",
    "dual", "dump", "dusk", "dust", "duty", "each", "earn", "ease", "east", "edge",
    "emit", "epic", "euro", "even", "ever", "evil", "exam", "face", "fact", "fail",
    "fair", "fake", "fall", "fame", "farm", "fast", "fate", "feel", "feet", "fell",
    "felt", "file", "fill", "film", "find", "fine", "fire", "firm", "fish", "fist",
    "flag", "flat", "flew", "flip", "flow", "foam", "folk", "fond", "font", "food",
    "foot", "ford", "fore", "fork", "form", "fort", "foul", "four", "free", "from",
    "fuel", "full", "fume", "fund", "fury", "fuse", "gain", "game", "gang", "gave",
    "gear", "germ", "gift", "gist", "give", "glad", "glow", "glue", "goal", "goes",
    "gold", "golf", "gone", "good", "grab", "grew", "grid", "grim", "grip", "grit",
    "grow", "gulf", "gust", "hack", "half", "hall", "halt", "hand", "hang", "hard",
    "harm", "harp", "hash", "hate", "have", "head", "heat", "heel", "held", "help",
    "here", "hero", "hide", "high", "hill", "hint", "hire", "hold", "hole", "home",
    "hook", "hope", "horn", "host", "hour", "huge", "hull", "hunt", "hurt", "idea",
    "idle", "inch", "into", "iron", "item", "join", "joke", "jump", "just", "keen",
    "keep", "kill", "kind", "king", "knot", "know", "lack", "lake", "land", "lane",
    "last", "late", "lead", "leaf", "leak", "lean", "left", "lend", "lens", "less",
    "lick", "life", "lift", "like", "lime", "line", "link", "lion", "list", "live",
    "load", "loan", "lock", "loft", "loop", "lord", "lore", "lose", "loss", "lost",
    "loud", "love", "luck", "lung", "made", "mail", "main", "make", "male", "mall",
    "many", "mark", "mask", "mass", "mast", "math", "maze", "meal", "mean", "meat",
    "meet", "memo", "menu", "mere", "mesh", "mild", "milk", "mill", "mime", "mind",
    "mine", "mint", "miss", "mode", "monk", "mood", "moon", "more", "most", "move",
    "much", "must", "name", "navy", "near", "neck", "need", "nest", "news", "next",
    "nice", "node", "norm", "note", "noun", "null", "oath", "open", "oral", "over",
    "pace", "page", "paid", "pain", "pair", "pale", "palm", "park", "part", "pass",
    "past", "path", "peak", "peel", "peer", "pile", "pine", "pink", "pipe", "plan",
    "play", "plea", "plot", "plug", "plum", "plus", "poem", "poll", "polo", "pond",
    "pool", "poor", "pope", "port", "pose", "post", "pour", "prey", "prop", "pull",
    "pump", "pure", "push", "race", "rack", "rail", "rain", "rank", "rate", "read",
    "real", "reap", "rear", "reef", "rely", "rent", "rest", "rice", "rich", "ride",
    "ring", "rise", "risk", "road", "roam", "roar", "robe", "rock", "rode", "role",
    "roll", "roof", "room", "root", "rope", "rose", "ruin", "rule", "rush", "rust",
    "safe", "sage", "sail", "sake", "sale", "salt", "same", "sand", "sang", "sank",
    "save", "scan", "seal", "seat", "seed", "self", "sell", "send", "sent", "sewn",
    "shed", "ship", "shop", "shot", "show", "shut", "sick", "sign", "silk", "silo",
    "sing", "sink", "site", "size", "skin", "skip", "skull", "slab", "slam", "slap",
    "slim", "slip", "slot", "slow", "slug", "snap", "snow", "soak", "sock", "soft",
    "soil", "sold", "sole", "some", "song", "soon", "sort", "soul", "span", "spar",
    "spin", "spot", "spur", "star", "stay", "stem", "step", "stir", "stop", "stub",
    "such", "suit", "sure", "swap", "swim", "tail", "take", "talk", "tall", "tank",
    "tape", "task", "team", "tear", "tell", "tend", "tent", "term", "test", "text",
    "than", "them", "then", "they", "thin", "this", "tick", "tide", "tile", "till",
    "time", "tire", "toll", "tomb", "tone", "tool", "tops", "tore", "torn", "tort",
    "toss", "tour", "town", "trek", "trim", "trio", "trip", "true", "tube", "tune",
    "turf", "turn", "twin", "type", "unit", "upon", "used", "user", "vary", "vast",
    "veil", "verb", "very", "vest", "view", "vine", "void", "volt", "vote", "wade",
    "wage", "wake", "walk", "wall", "wand", "warm", "warp", "wary", "wave", "ways",
    "wear", "weed", "week", "well", "went", "were", "west", "wide", "wild", "will",
    "wind", "wine", "wing", "wire", "wise", "with", "woke", "wolf", "wood", "wool",
    "word", "work", "worn", "wrap", "writ", "yard", "year", "yell", "zero", "zone",
];

/// Returns the number of words in the word list.
#[allow(dead_code)]
pub fn word_count() -> usize {
    WORDS.len()
}

/// Generates a random code phrase in the form `N-word-word-word`.
///
/// The number prefix (`1`–`999`) combined with three random words from the
/// built-in word list gives a large code space while remaining easy to
/// communicate verbally.
pub fn generate_code() -> String {
    let mut rng = rand::thread_rng();
    let num: u16 = rng.gen_range(1..=999);
    let w1 = WORDS[rng.gen_range(0..WORDS.len())];
    let w2 = WORDS[rng.gen_range(0..WORDS.len())];
    let w3 = WORDS[rng.gen_range(0..WORDS.len())];
    format!("{}-{}-{}-{}", num, w1, w2, w3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_has_expected_format() {
        let code = generate_code();
        let parts: Vec<&str> = code.splitn(4, '-').collect();
        assert_eq!(parts.len(), 4, "code should have 4 dash-separated parts");
        let n: u16 = parts[0].parse().expect("first part should be a number");
        assert!((1..=999).contains(&n), "number should be in 1..=999");
        assert!(!parts[1].is_empty());
        assert!(!parts[2].is_empty());
        assert!(!parts[3].is_empty());
    }

    #[test]
    fn word_list_not_empty() {
        assert!(word_count() > 0);
    }
}
