package bwcrypto

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	lowerAll        = "abcdefghijklmnopqrstuvwxyz"
	lowerSafe       = "abcdefghijkmnpqrstuvwxyz"
	upperAll        = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	upperSafe       = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digitsAll       = "0123456789"
	digitsSafe      = "23456789"
	symbolsStandard = "!@#$%^&*()-_=+[]{}:;,.?"
)

// PasswordGenOptions configures pure-Go CSPRNG password generation.
type PasswordGenOptions struct {
	Length         int
	Lower          bool
	Upper          bool
	Digits         bool
	Symbols        bool
	AvoidAmbiguous bool
}

// DefaultPasswordGenOptions returns balanced defaults (20 chars, mixed case, digits, symbols).
func DefaultPasswordGenOptions() PasswordGenOptions {
	return PasswordGenOptions{
		Length:  20,
		Lower:   true,
		Upper:   true,
		Digits:  true,
		Symbols: true,
	}
}

// GeneratePassword creates a cryptographically random password honoring opts.
func GeneratePassword(opts PasswordGenOptions) (string, error) {
	if opts.Length == 0 {
		opts.Length = 20
	}
	if opts.Length < 4 || opts.Length > 256 {
		return "", fmt.Errorf("bwcrypto: password length %d out of range (4..256)", opts.Length)
	}

	if !opts.Lower && !opts.Upper && !opts.Digits && !opts.Symbols {
		opts.Lower = true
		opts.Upper = true
		opts.Digits = true
	}

	var sets []string
	var pool strings.Builder
	addSet := func(all, safe string) {
		s := all
		if opts.AvoidAmbiguous {
			s = safe
		}
		sets = append(sets, s)
		pool.WriteString(s)
	}
	if opts.Lower {
		addSet(lowerAll, lowerSafe)
	}
	if opts.Upper {
		addSet(upperAll, upperSafe)
	}
	if opts.Digits {
		addSet(digitsAll, digitsSafe)
	}
	if opts.Symbols {
		addSet(symbolsStandard, symbolsStandard)
	}

	if len(sets) == 0 {
		return "", errors.New("bwcrypto: at least one character class must be enabled")
	}
	if opts.Length < len(sets) {
		return "", fmt.Errorf("bwcrypto: password length %d must be at least %d for selected character sets", opts.Length, len(sets))
	}

	out := make([]byte, opts.Length)
	idx := 0
	for _, s := range sets {
		ch, err := randChar(s)
		if err != nil {
			return "", err
		}
		out[idx] = ch
		idx++
	}
	combined := pool.String()
	for idx < opts.Length {
		ch, err := randChar(combined)
		if err != nil {
			return "", err
		}
		out[idx] = ch
		idx++
	}

	// Fisher-Yates shuffle with unbiased crypto/rand indices.
	for i := len(out) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

// PassphraseGenOptions configures Diceware-style passphrase generation.
type PassphraseGenOptions struct {
	Words        int
	Separator    string
	Capitalize   bool
	IncludeDigit bool
}

// DefaultPassphraseGenOptions returns standard defaults (5 words, hyphen separator).
func DefaultPassphraseGenOptions() PassphraseGenOptions {
	return PassphraseGenOptions{
		Words:     5,
		Separator: "-",
	}
}

// GeneratePassphrase generates a CSPRNG passphrase from a curated 512-word list.
func GeneratePassphrase(opts PassphraseGenOptions) (string, error) {
	if opts.Words == 0 {
		opts.Words = 5
	}
	if opts.Words < 3 || opts.Words > 32 {
		return "", fmt.Errorf("bwcrypto: passphrase word count %d out of range (3..32)", opts.Words)
	}

	words := make([]string, opts.Words)
	for i := range words {
		idx, err := randInt(len(passphraseWords))
		if err != nil {
			return "", err
		}
		w := passphraseWords[idx]
		if opts.Capitalize && len(w) > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		words[i] = w
	}

	if opts.IncludeDigit {
		pos, err := randInt(len(words))
		if err != nil {
			return "", err
		}
		d, err := randInt(10)
		if err != nil {
			return "", err
		}
		words[pos] = fmt.Sprintf("%s%d", words[pos], d)
	}

	return strings.Join(words, opts.Separator), nil
}

func randInt(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("bwcrypto: csprng read: %w", err)
	}
	return int(v.Int64()), nil
}

func randChar(set string) (byte, error) {
	idx, err := randInt(len(set))
	if err != nil {
		return 0, err
	}
	return set[idx], nil
}

// 512 distinct, readable, unambiguous English words (9 bits per word).
var passphraseWords = [...]string{
	"acorn", "adobe", "agate", "agent", "agile", "album", "alder", "alert",
	"algae", "alien", "alloy", "almond", "aloft", "alpha", "alpine", "amber",
	"amble", "ample", "anchor", "angel", "angle", "anise", "ankle", "annex",
	"anvil", "apex", "apple", "apron", "arbor", "ardor", "arena", "argon",
	"armor", "aroma", "arrow", "aspen", "asset", "atlas", "attic", "audio",
	"audit", "auger", "aurora", "autumn", "avail", "avert", "award", "aware",
	"axiom", "azure", "bacon", "badge", "badger", "bagel", "baker", "balm",
	"bamboo", "banjo", "barge", "barley", "barn", "baron", "barrel", "basalt",
	"basic", "basil", "basin", "batch", "baton", "beacon", "beaker", "beam",
	"beast", "beech", "belay", "bench", "berry", "berth", "bevel", "bison",
	"blade", "blame", "blank", "blast", "blaze", "bleak", "blend", "bless",
	"blink", "block", "bloom", "bluff", "board", "boast", "bonus", "boost",
	"booth", "bough", "bound", "boxer", "brace", "braid", "brake", "branch",
	"brand", "brass", "brave", "bread", "break", "breeze", "briar", "brick",
	"bride", "brief", "brine", "bring", "brink", "brisk", "broad", "brook",
	"broom", "brown", "brush", "buckle", "budget", "buffer", "bugle", "build",
	"bulge", "bunch", "bunker", "buoy", "burrow", "burst", "cabin", "cable",
	"cacao", "cache", "cactus", "cadet", "cairn", "camel", "cameo", "canal",
	"candy", "canoe", "canon", "canyon", "caper", "cargo", "carol", "carry",
	"carve", "castle", "catch", "cater", "cause", "cedar", "cello", "chafe",
	"chain", "chair", "chalk", "champ", "chant", "charm", "chart", "chase",
	"check", "cheek", "cheer", "chess", "chest", "chick", "chief", "child",
	"chili", "chill", "chime", "china", "chip", "chirp", "choir", "choke",
	"chord", "chore", "churn", "cider", "cigar", "cinch", "circa", "citrus",
	"civic", "civil", "claim", "clamp", "clang", "clasp", "clean", "clear",
	"cleat", "cleft", "clerk", "click", "cliff", "climb", "cling", "cloak",
	"clock", "clone", "close", "cloth", "cloud", "clove", "clown", "coach",
	"coast", "cobra", "cocoa", "codec", "comet", "comic", "comma", "conch",
	"condo", "coral", "cornet", "couch", "cough", "count", "court", "cover",
	"craft", "crane", "crate", "crave", "crawl", "craze", "creak", "cream",
	"creek", "creep", "crest", "cricket", "crisp", "crook", "cross", "crowd",
	"crown", "crude", "cruel", "cruise", "crumb", "crush", "crust", "crypt",
	"cubic", "cumin", "cupid", "curio", "curve", "cycle", "cypress", "dagger",
	"daily", "dairy", "daisy", "dance", "dandy", "dart", "datum", "daunt",
	"dazzle", "dealt", "debut", "decay", "decoy", "delta", "delve", "demon",
	"denim", "dense", "depot", "depth", "derby", "desk", "detour", "deuce",
	"diary", "digit", "diner", "dingo", "diode", "disco", "ditch", "diver",
	"dizzy", "dodge", "doing", "dolphin", "donor", "donut", "dorsal", "double",
	"dough", "dowel", "dozen", "draft", "drain", "drake", "drama", "drape",
	"drawl", "drawn", "dread", "dream", "dress", "drift", "drill", "drink",
	"drive", "droit", "drone", "droop", "dross", "drove", "drown", "druid",
	"dryer", "duck", "duet", "dune", "duped", "dusk", "dusty", "dutch",
	"duvet", "dwarf", "dwell", "eagle", "early", "earth", "easel", "eaves",
	"ebony", "echo", "eclipse", "eddy", "edge", "edify", "edict", "eerie",
	"eight", "eject", "elbow", "elder", "elect", "elfin", "elite", "elude",
	"elves", "ember", "emcee", "emery", "emoji", "emote", "empty", "enact",
	"endow", "enema", "enjoy", "ennui", "ensue", "enter", "entry", "envoy",
	"epoch", "equal", "equip", "erase", "erect", "erode", "error", "erupt",
	"essay", "ether", "ethic", "evade", "event", "every", "evict", "evoke",
	"exact", "exalt", "excel", "exert", "exile", "exist", "expel", "extol",
	"extra", "exult", "fable", "facet", "facto", "faint", "fairy", "faith",
	"false", "fancy", "farce", "fatal", "fault", "fauna", "favor", "feast",
	"feign", "feline", "fence", "feral", "ferry", "fetal", "fetch", "feud",
	"fever", "fiber", "field", "fiend", "fiery", "fifth", "fifty", "fight",
	"filch", "filet", "filly", "filmy", "filth", "final", "finch", "finer",
	"first", "firth", "fishy", "fjord", "flack", "flail", "flair", "flake",
	"flame", "flank", "flare", "flash", "flask", "fleck", "fleet", "flesh",
	"flick", "flier", "fling", "flint", "flirt", "float", "flock", "flood",
	"floor", "flora", "floss", "flour", "flout", "flown", "fluid", "fluke",
	"flume", "flung", "flunk", "flush", "flute", "foamy", "focal", "focus",
	"foggy", "foist", "folio", "folly", "foray", "force", "forge", "forgo",
	"forte", "forth", "forty", "forum", "fossil", "foster", "found", "foyer",
	"frail", "frame", "frank", "fraud", "freak", "fresh", "friar", "fried",
	"frill", "frisk", "fritz", "frock", "frond", "front", "frost", "froth",
	"frown", "froze", "fruit", "fudge", "fuel", "fully", "fungi", "funky",
	"funny", "furor", "furry", "fussy", "fuzzy", "gable", "gaffe", "gaily",
	"gamer", "gamma", "gamut", "gassy", "gaudy", "gauge", "gaunt", "gauze",
	"gavel", "gawky", "gazer", "gecko", "geeky", "geese", "genie", "genre",
	"ghost", "ghoul", "giant", "giddy", "gipsy", "girly", "girth", "given",
	"giver", "glade", "gland", "glare", "glass", "glaze", "gleam", "glean",
	"glide", "glint", "gloat", "globe", "gloom", "glory", "gloss", "glove",
	"glyph", "gnash", "gnome", "godly", "going", "golem", "golly", "goner",
	"goody", "gooey", "goofy", "goose", "gorge", "gouge", "gourd", "grace",
	"grade", "graft", "grail", "grain", "grand", "grant", "grape", "graph",
	"grasp", "grass", "grate", "grave", "gravy", "graze", "great", "greed",
	"green", "greet", "grief", "grill", "grime", "grimy", "grind", "gripe",
	"groan", "groin", "groom", "grope", "gross", "group", "grout", "grove",
	"growl", "grown", "gruel", "gruff", "grunt", "guard", "guava", "guess",
	"guest", "guide", "guild", "guile", "guilt", "guise", "gulch", "gully",
}
