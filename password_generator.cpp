// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#include "password_generator.h"
#include "vault.h"
#include <windows.h>
#include <cmath>
#include <vector>

namespace PasswordGenerator
{
	// 2048 unique lowercase ASCII words (11 bits of entropy per word).
	// Keep entries unique: duplicates silently reduce passphrase entropy.
	static const std::wstring kWords[] = {
		L"amber", L"brave", L"cedar", L"delta", L"eagle", L"flint", L"grape", L"harbor",
		L"ivory", L"jasper", L"koala", L"lunar", L"maple", L"noble", L"ocean", L"prism",
		L"quartz", L"river", L"stone", L"thorn", L"umber", L"velvet", L"walnut", L"xenon",
		L"yonder", L"zephyr", L"acorn", L"blaze", L"coral", L"dune", L"ember", L"frost",
		L"grove", L"haven", L"iron", L"juniper", L"kernel", L"lotus", L"meadow", L"nimbus",
		L"orchid", L"pebble", L"quiver", L"ridge", L"sable", L"timber", L"ultra", L"vortex",
		L"willow", L"yarn", L"zenith", L"anchor", L"breeze", L"crystal", L"drift", L"echo",
		L"fern", L"glade", L"horizon", L"island", L"jetty", L"knoll", L"lantern", L"moss",
		L"nectar", L"opal", L"pine", L"quarry", L"reef", L"spark", L"tundra", L"vivid",
		L"wharf", L"yucca", L"zinc", L"aspen", L"birch", L"cliff", L"abbey", L"elm",
		L"flame", L"gulf", L"heather", L"inlet", L"jade", L"kelp", L"larch", L"mirth",
		L"nut", L"olive", L"petal", L"quill", L"rust", L"sage", L"tide", L"vine",
		L"wren", L"yolk", L"azure", L"bloom", L"cinder", L"dawn", L"beacon", L"flux",
		L"cobalt", L"hill", L"ice", L"drizzle", L"lake", L"mud", L"north", L"oak",
		L"peak", L"quilt", L"rain", L"sun", L"fjord", L"garnet", L"wave", L"yew",
		L"hollow", L"indigo", L"kestrel", L"lagoon", L"marble", L"nomad", L"onyx", L"prairie",
		L"abacus", L"absorb", L"accent", L"accord", L"across", L"acting", L"active", L"actor",
		L"adjust", L"admire", L"advent", L"advice", L"afford", L"agency", L"agenda", L"agile",
		L"agree", L"ahead", L"alarm", L"album", L"alert", L"alias", L"align", L"alive",
		L"alley", L"allow", L"alloy", L"almost", L"alone", L"along", L"alpha", L"altar",
		L"alter", L"always", L"amaze", L"amid", L"among", L"ample", L"angel", L"anger",
		L"angle", L"angry", L"animal", L"ankle", L"annex", L"annual", L"answer", L"anthem",
		L"anvil", L"apart", L"apex", L"appeal", L"apple", L"apply", L"apron", L"archer",
		L"arctic", L"arena", L"argue", L"arise", L"armor", L"army", L"aroma", L"around",
		L"array", L"arrow", L"artist", L"ascend", L"aspect", L"assert", L"asset", L"assist",
		L"assure", L"atlas", L"atom", L"attach", L"attain", L"attend", L"attic", L"audit",
		L"august", L"aunt", L"author", L"auto", L"autumn", L"avenue", L"avoid", L"awake",
		L"award", L"aware", L"away", L"awesome", L"axis", L"baby", L"badge", L"bagpipe",
		L"bake", L"balance", L"balcony", L"ballad", L"ballet", L"bamboo", L"banana", L"bandit",
		L"banjo", L"bank", L"banner", L"banquet", L"bark", L"barley", L"barn", L"barrel",
		L"basal", L"basic", L"basin", L"basket", L"batch", L"baton", L"battle", L"bayou",
		L"beach", L"beam", L"bean", L"beard", L"beast", L"beauty", L"become", L"beech",
		L"before", L"begin", L"behave", L"behalf", L"belief", L"bell", L"belong", L"below",
		L"belt", L"bench", L"berry", L"beside", L"best", L"better", L"beyond", L"bicep",
		L"bike", L"billion", L"bind", L"bingo", L"bison", L"bitter", L"black", L"blade",
		L"blame", L"blank", L"blast", L"blend", L"bless", L"blind", L"blink", L"bliss",
		L"block", L"blond", L"blue", L"bluff", L"blunt", L"blush", L"board", L"boat",
		L"body", L"boil", L"bold", L"bolt", L"bond", L"bone", L"bonus", L"book",
		L"boost", L"boot", L"border", L"bore", L"born", L"borrow", L"boss", L"bottle",
		L"bounce", L"bound", L"bowl", L"boxer", L"brace", L"braid", L"brain", L"branch",
		L"brass", L"bread", L"break", L"breath", L"brick", L"bridge", L"brief", L"bright",
		L"brim", L"bring", L"brisk", L"broad", L"bronze", L"brook", L"broom", L"broth",
		L"brown", L"brush", L"bubble", L"bucket", L"buckle", L"buddy", L"budget", L"buffalo",
		L"buffer", L"build", L"bulb", L"bulk", L"bundle", L"bunker", L"bunny", L"burden",
		L"bureau", L"burger", L"burst", L"bush", L"butter", L"button", L"buyer", L"buzz",
		L"cabin", L"cable", L"cactus", L"cafe", L"cage", L"cake", L"calm", L"camel",
		L"camera", L"camp", L"canal", L"canary", L"cancel", L"candle", L"candy", L"cane",
		L"cannon", L"canoe", L"canopy", L"canvas", L"canyon", L"capable", L"cape", L"capital",
		L"carbon", L"card", L"cargo", L"carpet", L"carrot", L"carry", L"cart", L"carve",
		L"case", L"cash", L"casino", L"castle", L"casual", L"catch", L"cater", L"cause",
		L"cave", L"cease", L"cellar", L"cement", L"census", L"center", L"cereal", L"chain",
		L"chair", L"chalk", L"champ", L"chance", L"change", L"chant", L"chaos", L"chapel",
		L"charge", L"charm", L"chart", L"chase", L"chat", L"cheap", L"check", L"cheek",
		L"cheer", L"cheese", L"cherry", L"chess", L"chest", L"chief", L"child", L"chill",
		L"chime", L"chip", L"choice", L"choir", L"choose", L"chop", L"chord", L"chorus",
		L"chrome", L"chunk", L"cider", L"cigar", L"cinema", L"circle", L"circus", L"cite",
		L"city", L"civic", L"civil", L"claim", L"clamp", L"clang", L"clash", L"clasp",
		L"class", L"claw", L"clay", L"clean", L"clear", L"clerk", L"click", L"client",
		L"climb", L"cling", L"clinic", L"clip", L"cloak", L"clock", L"clone", L"close",
		L"cloth", L"cloud", L"clove", L"clown", L"club", L"clue", L"clump", L"coach",
		L"coast", L"coat", L"cobra", L"cocoa", L"code", L"coffee", L"coil", L"coin",
		L"cold", L"collar", L"color", L"column", L"comb", L"combat", L"come", L"comet",
		L"comic", L"comma", L"common", L"compel", L"comply", L"condor", L"cone", L"config",
		L"consul", L"convex", L"cook", L"cool", L"copper", L"copy", L"cord", L"core",
		L"cork", L"corn", L"corner", L"cosmic", L"cost", L"cotton", L"couch", L"could",
		L"count", L"county", L"couple", L"coupon", L"course", L"court", L"cousin", L"cover",
		L"cozy", L"crab", L"crack", L"cradle", L"craft", L"crane", L"crash", L"crate",
		L"crave", L"crawl", L"craze", L"cream", L"create", L"credit", L"creek", L"creep",
		L"crest", L"crew", L"cricket", L"crisp", L"critic", L"crop", L"cross", L"crowd",
		L"crown", L"crude", L"cruise", L"crumb", L"crunch", L"crush", L"crust", L"cube",
		L"cuff", L"cult", L"cumin", L"cup", L"curb", L"cure", L"curl", L"curry",
		L"curve", L"custom", L"cycle", L"daily", L"dairy", L"daisy", L"dance", L"danger",
		L"daring", L"dark", L"dash", L"data", L"date", L"deal", L"dean", L"debate",
		L"debit", L"debug", L"decade", L"decay", L"decent", L"decide", L"deck", L"decode",
		L"decree", L"deduct", L"deep", L"deer", L"defeat", L"defect", L"defend", L"defer",
		L"define", L"degree", L"delay", L"delete", L"deli", L"demand", L"denim", L"dense",
		L"dental", L"depart", L"depend", L"deploy", L"depot", L"depth", L"deputy", L"derive",
		L"desert", L"design", L"desk", L"detail", L"detect", L"device", L"devote", L"dial",
		L"diary", L"dice", L"diesel", L"diet", L"differ", L"digest", L"digit", L"dime",
		L"dine", L"dinner", L"direct", L"dirt", L"disc", L"dish", L"disk", L"ditch",
		L"dive", L"divide", L"dock", L"doctor", L"dodge", L"dolphin", L"dome", L"donate",
		L"donor", L"door", L"dose", L"double", L"doubt", L"dough", L"dove", L"down",
		L"dozen", L"draft", L"drag", L"dragon", L"drain", L"drama", L"drape", L"draw",
		L"dream", L"dress", L"dried", L"drill", L"drink", L"drive", L"drop", L"drum",
		L"dry", L"duck", L"duet", L"dull", L"dumb", L"dump", L"dunk", L"dusk",
		L"dust", L"duty", L"dwarf", L"dwell", L"dynamic", L"eager", L"early", L"earn",
		L"earth", L"ease", L"east", L"easy", L"eat", L"ebony", L"edit", L"editor",
		L"effect", L"effort", L"egg", L"eight", L"elbow", L"elder", L"elect", L"eleven",
		L"elite", L"email", L"emblem", L"emerge", L"empire", L"employ", L"empty", L"enable",
		L"enact", L"engage", L"engine", L"enjoy", L"enrich", L"enroll", L"ensure", L"enter",
		L"entire", L"entity", L"entry", L"envoy", L"enzyme", L"epic", L"equal", L"equip",
		L"erase", L"erect", L"error", L"escape", L"escort", L"essay", L"estate", L"ethics",
		L"even", L"event", L"ever", L"every", L"evolve", L"exact", L"exam", L"exceed",
		L"excel", L"except", L"excess", L"excite", L"excuse", L"exempt", L"exert", L"exile",
		L"exist", L"exit", L"exotic", L"expand", L"expect", L"expert", L"expire", L"export",
		L"expose", L"extend", L"extent", L"extra", L"fable", L"fabric", L"face", L"facet",
		L"fact", L"fade", L"fail", L"faint", L"fair", L"fairy", L"faith", L"fake",
		L"fall", L"false", L"fame", L"family", L"fancy", L"fang", L"farm", L"fast",
		L"fatal", L"father", L"fault", L"favor", L"feast", L"feat", L"fee", L"feed",
		L"feel", L"feline", L"fellow", L"felt", L"female", L"fence", L"ferry", L"fetch",
		L"fever", L"few", L"fiber", L"field", L"fierce", L"fifth", L"fifty", L"fig",
		L"fight", L"figure", L"file", L"fill", L"film", L"filter", L"final", L"find",
		L"fine", L"finger", L"finish", L"fire", L"firm", L"first", L"fish", L"fist",
		L"fit", L"five", L"fix", L"fizz", L"flag", L"flake", L"flap", L"flare",
		L"flash", L"flask", L"flat", L"flavor", L"flesh", L"flex", L"flick", L"flight",
		L"flip", L"float", L"flock", L"flood", L"floor", L"flora", L"flour", L"flow",
		L"flower", L"fluent", L"fluid", L"flute", L"foam", L"focus", L"fog", L"foil",
		L"fold", L"folk", L"follow", L"fond", L"font", L"food", L"fool", L"foot",
		L"forbid", L"force", L"ford", L"forest", L"forge", L"forget", L"fork", L"form",
		L"format", L"former", L"fort", L"forum", L"fossil", L"foster", L"found", L"four",
		L"fox", L"frame", L"frank", L"fraud", L"free", L"freeze", L"fresh", L"friday",
		L"friend", L"frog", L"from", L"front", L"frown", L"frozen", L"fruit", L"fuel",
		L"full", L"fun", L"fund", L"funny", L"furnace", L"fury", L"fuse", L"fusion",
		L"future", L"fuzzy", L"gadget", L"gain", L"gala", L"galaxy", L"gallon", L"gallop",
		L"game", L"gap", L"garage", L"garden", L"garlic", L"gas", L"gate", L"gather",
		L"gauge", L"gaze", L"gear", L"gecko", L"gel", L"gem", L"gender", L"genius",
		L"gentle", L"genuine", L"gerbil", L"ghost", L"giant", L"gift", L"giggle", L"ginger",
		L"girl", L"give", L"glad", L"glance", L"glare", L"glass", L"gleam", L"glide",
		L"glimpse", L"glint", L"globe", L"gloom", L"glory", L"gloss", L"glove", L"glow",
		L"glue", L"goal", L"goat", L"gold", L"golf", L"good", L"goose", L"gorge",
		L"gossip", L"govern", L"gown", L"grab", L"grace", L"grade", L"grain", L"grand",
		L"grant", L"graph", L"grasp", L"grass", L"grate", L"gravel", L"gray", L"graze",
		L"great", L"greed", L"green", L"greet", L"grid", L"grief", L"grill", L"grim",
		L"grin", L"grind", L"grip", L"grit", L"groan", L"ground", L"group", L"growl",
		L"grown", L"growth", L"grub", L"guard", L"guava", L"guess", L"guest", L"guide",
		L"guild", L"guilt", L"guitar", L"gull", L"gum", L"gusto", L"gym", L"habit",
		L"hail", L"hair", L"half", L"hall", L"halo", L"halt", L"hammer", L"hand",
		L"handle", L"handy", L"hang", L"happen", L"happy", L"hard", L"hardy", L"harm",
		L"harp", L"harsh", L"harvest", L"haste", L"hat", L"hatch", L"hate", L"haul",
		L"haunt", L"hawk", L"hazard", L"head", L"heal", L"health", L"heap", L"heart",
		L"heat", L"heavy", L"hedge", L"heel", L"height", L"heir", L"held", L"helix",
		L"hello", L"helm", L"help", L"hemp", L"hence", L"herb", L"herd", L"hero",
		L"heron", L"hide", L"high", L"hike", L"hint", L"hip", L"hire", L"hiss",
		L"hive", L"hobby", L"hockey", L"hold", L"hole", L"holiday", L"home", L"honey",
		L"hood", L"hoof", L"hook", L"hoop", L"hope", L"horn", L"horse", L"hose",
		L"host", L"hotel", L"hour", L"house", L"hover", L"howl", L"huge", L"human",
		L"humble", L"humid", L"humor", L"hunch", L"hunt", L"hurdle", L"hurry", L"hurt",
		L"hush", L"husky", L"hut", L"hybrid", L"hymn", L"icon", L"idea", L"ideal",
		L"idiom", L"idle", L"idol", L"igloo", L"image", L"impact", L"import", L"impose",
		L"improve", L"impulse", L"inch", L"income", L"incur", L"index", L"indoor", L"induce",
		L"infant", L"infect", L"infer", L"info", L"ingest", L"inhale", L"inject", L"injury",
		L"inland", L"inner", L"input", L"insect", L"insert", L"inside", L"insist", L"intact",
		L"intake", L"intend", L"intent", L"invent", L"invest", L"invite", L"invoke", L"inward",
		L"iris", L"ironic", L"issue", L"item", L"jacket", L"jaguar", L"jam", L"jar",
		L"jaw", L"jazz", L"jeans", L"jelly", L"jersey", L"jest", L"jet", L"jewel",
		L"jigsaw", L"job", L"join", L"joke", L"jolly", L"jolt", L"journal", L"journey",
		L"joy", L"judge", L"juice", L"juicy", L"jumbo", L"jump", L"june", L"jungle",
		L"junior", L"junk", L"jury", L"just", L"kale", L"karma", L"kayak", L"keen",
		L"keep", L"kennel", L"kept", L"kettle", L"key", L"kick", L"kid", L"kidney",
		L"kill", L"kiln", L"kind", L"king", L"kiosk", L"kiss", L"kit", L"kite",
		L"kitten", L"kiwi", L"knee", L"knew", L"knife", L"knit", L"knob", L"knock",
		L"knot", L"know", L"label", L"labor", L"lace", L"lack", L"ladder", L"ladle",
		L"lady", L"lamb", L"lamp", L"lance", L"land", L"lane", L"lap", L"laptop",
		L"large", L"laser", L"last", L"latch", L"late", L"latin", L"laugh", L"launch",
		L"lava", L"lawn", L"lawsuit", L"layer", L"lazy", L"lead", L"leaf", L"league",
		L"leak", L"lean", L"leap", L"learn", L"lease", L"least", L"leather", L"leave",
		L"ledge", L"left", L"leg", L"legacy", L"legal", L"legend", L"lemon", L"lend",
		L"length", L"lens", L"leopard", L"lesson", L"letter", L"level", L"lever", L"liar",
		L"liberty", L"life", L"lift", L"light", L"lilac", L"lily", L"limb", L"lime",
		L"limit", L"linen", L"linger", L"link", L"lion", L"lip", L"liquid", L"list",
		L"listen", L"little", L"live", L"lizard", L"load", L"loaf", L"loan", L"lobby",
		L"local", L"lock", L"locus", L"lodge", L"loft", L"log", L"logic", L"logo",
		L"lone", L"long", L"look", L"loop", L"loose", L"lord", L"lose", L"loss",
		L"lost", L"loud", L"lounge", L"love", L"low", L"loyal", L"luck", L"lucky",
		L"luggage", L"lumber", L"lump", L"lunch", L"lung", L"lure", L"lush", L"luxury",
		L"lyric", L"macro", L"mad", L"magic", L"magnet", L"maid", L"mail", L"main",
		L"major", L"make", L"male", L"mall", L"malt", L"mammal", L"man", L"manage",
		L"mango", L"manner", L"manor", L"manual", L"many", L"map", L"march", L"margin",
		L"marine", L"mark", L"market", L"marry", L"marsh", L"mask", L"mass", L"mast",
		L"master", L"match", L"mate", L"math", L"matrix", L"matter", L"mature", L"maximum",
		L"may", L"mayor", L"maze", L"meal", L"mean", L"meat", L"medal", L"media",
		L"medic", L"medium", L"meet", L"melon", L"melt", L"member", L"memo", L"memory",
		L"mend", L"mental", L"menu", L"mercy", L"merge", L"merit", L"merry", L"mesh",
		L"message", L"metal", L"meter", L"method", L"metric", L"middle", L"might", L"mild",
		L"mile", L"milk", L"mill", L"mimic", L"mind", L"mine", L"minor", L"mint",
		L"minus", L"minute", L"mirror", L"misery", L"miss", L"mist", L"mix", L"mobile",
		L"mode", L"model", L"modem", L"modern", L"modest", L"modify", L"moist", L"molar",
		L"mold", L"moment", L"money", L"monk", L"month", L"mood", L"moon", L"moose",
		L"moral", L"more", L"morning", L"mortal", L"motel", L"mother", L"motion", L"motor",
		L"mount", L"mouse", L"mouth", L"move", L"movie", L"much", L"muffin", L"mule",
		L"multi", L"mumble", L"mural", L"muscle", L"museum", L"music", L"musk", L"must",
		L"mute", L"mutual", L"mystery", L"myth", L"nachos", L"nail", L"naive", L"name",
		L"napkin", L"narrow", L"nasal", L"nation", L"native", L"nature", L"naval", L"navy",
		L"near", L"neat", L"nebula", L"neck", L"need", L"needle", L"negate", L"neglect",
		L"neon", L"nephew", L"nerve", L"nest", L"net", L"neural", L"never", L"new",
		L"news", L"next", L"nice", L"nickel", L"niece", L"night", L"nil", L"nine",
		L"ninth", L"noisy", L"none", L"noodle", L"normal", L"nose", L"notch", L"note",
		L"notice", L"noun", L"novel", L"now", L"nozzle", L"nuclear", L"nude", L"nudge",
		L"number", L"nurse", L"oath", L"oat", L"obey", L"object", L"oblige", L"obtain",
		L"occur", L"odd", L"odor", L"off", L"offer", L"office", L"often", L"oil",
		L"okay", L"old", L"omega", L"omit", L"once", L"one", L"onion", L"online",
		L"only", L"onto", L"open", L"opera", L"opine", L"oppose", L"optic", L"option",
		L"orange", L"orbit", L"order", L"organ", L"orient", L"origin", L"ornate", L"orphan",
		L"other", L"otter", L"ounce", L"outer", L"output", L"oval", L"oven", L"over",
		L"owe", L"owl", L"own", L"owner", L"oxide", L"oxygen", L"oyster", L"ozone",
		L"pace", L"pack", L"paddle", L"page", L"paid", L"pail", L"pain", L"paint",
		L"pair", L"palace", L"pale", L"palm", L"pan", L"panda", L"panel", L"panic",
		L"pansy", L"pant", L"paper", L"parade", L"parcel", L"pardon", L"parent", L"park",
		L"parrot", L"part", L"party", L"pass", L"pasta", L"paste", L"patch", L"path",
		L"patio", L"patrol", L"pause", L"pave", L"paw", L"pay", L"peace", L"peach",
		L"peanut", L"pear", L"pearl", L"pecan", L"pedal", L"peek", L"peel", L"peer",
		L"pelican", L"pen", L"pencil", L"people", L"pepper", L"perch", L"peril", L"period",
		L"permit", L"person", L"pest", L"pet", L"phase", L"phone", L"photo", L"phrase",
		L"piano", L"pick", L"picnic", L"pie", L"piece", L"pier", L"pig", L"pigeon",
		L"pike", L"pile", L"pill", L"pilot", L"pin", L"pinch", L"pink", L"pint",
		L"pioneer", L"pipe", L"pirate", L"pistol", L"pitch", L"pity", L"pixel", L"pizza",
		L"place", L"plaid", L"plain", L"plan", L"plane", L"planet", L"plank", L"plant",
		L"plate", L"play", L"plaza", L"plea", L"plead", L"please", L"pledge", L"pliers",
		L"plight", L"plot", L"plow", L"pluck", L"plug", L"plum", L"plumb", L"plunge",
		L"plus", L"plush", L"poem", L"poet", L"point", L"poise", L"poker", L"polar",
		L"pole", L"police", L"policy", L"polish", L"polite", L"pollen", L"polo", L"pond",
		L"pony", L"pool", L"poor", L"pop", L"porch", L"pork", L"port", L"pose",
		L"post", L"potato", L"pouch", L"pound", L"pour", L"powder", L"power", L"praise",
		L"pray", L"prefer", L"prefix", L"press", L"pretty", L"price", L"pride", L"priest",
		L"primary", L"prince", L"print", L"prior", L"prison", L"prize", L"probe", L"process",
		L"profit", L"program", L"project", L"promote", L"prompt", L"prong", L"proof", L"proper",
		L"prose", L"proud", L"prove", L"prune", L"psalm", L"public", L"puddle", L"puff",
		L"pull", L"pulp", L"pulse", L"pump", L"punch", L"pupil", L"puppy", L"pure",
		L"purple", L"purse", L"push", L"put", L"puzzle", L"pyramid", L"python", L"quail",
		L"quake", L"quality", L"quant", L"quarter", L"queen", L"quest", L"quick", L"quiet",
		L"quirk", L"quit", L"quota", L"quote", L"rabbit", L"race", L"rack", L"radar",
		L"radio", L"radish", L"raffle", L"raft", L"rag", L"rage", L"rail", L"raise",
		L"rally", L"ram", L"ramp", L"ranch", L"random", L"range", L"rank", L"rapid",
		L"rare", L"rash", L"rasp", L"rate", L"ratio", L"raven", L"raw", L"razor",
		L"reach", L"react", L"read", L"ready", L"real", L"realm", L"reap", L"rear",
		L"reason", L"rebel", L"recall", L"recipe", L"record", L"recover", L"recruit", L"red",
		L"reduce", L"reed", L"refer", L"reform", L"refuge", L"refuse", L"regain", L"region",
		L"regret", L"regular", L"reject", L"relate", L"relax", L"relay", L"release", L"relic",
		L"relief", L"rely", L"remain", L"remark", L"remedy", L"remind", L"remote", L"remove",
		L"render", L"renew", L"rent", L"repair", L"repeat", L"repel", L"replace", L"replay",
		L"report", L"rescue", L"resend", L"resist", L"resolve", L"resort", L"rest", L"result",
		L"retail", L"retain", L"retire", L"retreat", L"return", L"reveal", L"review", L"revise",
		L"revive", L"revolt", L"reward", L"rhythm", L"rib", L"ribbon", L"rice", L"rich",
		L"rid", L"ride", L"rifle", L"right", L"rigid", L"rigor", L"rim", L"ring",
		L"rinse", L"riot", L"ripe", L"rise", L"risk", L"ritual", L"rival", L"road",
		L"roam", L"roar", L"roast", L"robe", L"robin", L"robot", L"rock", L"rocket",
		L"rod", L"rogue", L"role", L"roll", L"roof", L"room", L"root", L"rope",
		L"rose", L"rotate", L"rotor", L"rough", L"round", L"route", L"rover", L"row",
		L"royal", L"rub", L"ruby", L"rudder", L"rug", L"ruin", L"rule", L"rumor",
		L"run", L"rural", L"rush", L"rye", L"saddle", L"sad", L"safe", L"safari",
		L"saffron", L"sag", L"said", L"sail", L"saint", L"salad", L"salary", L"salmon",
		L"salon", L"salt", L"salute", L"same", L"sample", L"sand", L"sanity", L"sap",
		L"sash", L"satin", L"sauce", L"sauna", L"save", L"savor", L"saw", L"say",
		L"scale", L"scalp", L"scan", L"scare", L"scarf", L"scene", L"scent", L"school",
		L"scope", L"score", L"scout", L"scrap", L"scratch", L"screen", L"screw", L"script",
		L"scrub", L"sea", L"seal", L"seam", L"search", L"season", L"seat", L"second",
		L"secret", L"section", L"sector", L"secure", L"seed", L"seek", L"seem", L"seen",
		L"segment", L"select", L"self", L"sell", L"send", L"senior", L"sense", L"sensor",
		L"sentence", L"separate", L"sequel", L"series", L"serif", L"serve", L"session", L"set",
		L"settle", L"seven", L"several", L"severe", L"shadow", L"shaft", L"shake", L"shall",
		L"shallow", L"shame", L"shape", L"share", L"shark", L"sharp", L"shave", L"shawl",
		L"shed", L"sheep", L"sheet", L"shelf", L"shell", L"shelter", L"shield", L"shift",
		L"shine", L"ship", L"shirt", L"shock", L"shoe", L"shoot", L"shop", L"shore",
		L"short", L"shot", L"should", L"shout", L"show", L"shred", L"shrimp", L"shrink",
		L"shrug", L"shuffle", L"shun", L"shut", L"shy", L"sibling", L"sick", L"side",
		L"siege", L"sigh", L"sight", L"sign", L"signal", L"silent", L"silk", L"silly"
	};

	static const int kWordCount = (int)(sizeof(kWords) / sizeof(kWords[0]));

	// Returns a uniformly distributed value in [0, bound) using rejection sampling,
	// which avoids the modulo bias of `random % bound`.
	static bool RandomBelow(uint32_t bound, uint32_t& out)
	{
		if (bound == 0)
			return false;

		// Largest multiple of `bound` that fits in 32 bits; reject values at or above it.
		const uint32_t limit = 0xFFFFFFFFu - (0xFFFFFFFFu % bound);

		for (int attempt = 0; attempt < 64; ++attempt)
		{
			uint8_t buf[4] = {};
			if (!GenerateRandomBytes(buf, 4))
				return false;
			uint32_t val = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
						   ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
			if (val < limit)
			{
				out = val % bound;
				return true;
			}
		}
		return false;
	}

	static wchar_t ToLowerAscii(wchar_t c)
	{
		if (c >= L'A' && c <= L'Z')
			return (wchar_t)(c + (L'a' - L'A'));
		return c;
	}

	std::wstring Generate(int length, bool useUpper, bool useLower,
						  bool useDigits, bool useSymbols)
	{
		if (length < MinLength)
			length = MinLength;
		if (length > MaxLength)
			length = MaxLength;

		std::vector<const std::wstring*> selected;
		std::wstring charset;
		if (useUpper) { selected.push_back(&Uppercase); charset += Uppercase; }
		if (useLower) { selected.push_back(&Lowercase); charset += Lowercase; }
		if (useDigits) { selected.push_back(&Digits); charset += Digits; }
		if (useSymbols) { selected.push_back(&Symbols); charset += Symbols; }

		if (selected.empty())
		{
			selected.push_back(&Lowercase);
			charset = Lowercase;
		}

		std::wstring result;
		result.reserve(length);

		// Guarantee at least one character from each selected class.
		for (const std::wstring* cls : selected)
		{
			if ((int)result.size() >= length)
				break;
			uint32_t idx = 0;
			if (!RandomBelow((uint32_t)cls->size(), idx))
			{
				if (!result.empty())
					SecureZeroMemory(&result[0], result.size() * sizeof(wchar_t));
				return L"";
			}
			result += (*cls)[idx];
		}

		while ((int)result.size() < length)
		{
			uint32_t idx = 0;
			if (!RandomBelow((uint32_t)charset.size(), idx))
			{
				if (!result.empty())
					SecureZeroMemory(&result[0], result.size() * sizeof(wchar_t));
				return L"";
			}
			result += charset[idx];
		}

		// Fisher-Yates shuffle so guaranteed class characters are evenly distributed.
		for (int i = (int)result.size() - 1; i > 0; --i)
		{
			uint32_t j = 0;
			if (!RandomBelow((uint32_t)(i + 1), j))
			{
				if (!result.empty())
					SecureZeroMemory(&result[0], result.size() * sizeof(wchar_t));
				return L"";
			}
			wchar_t tmp = result[i];
			result[i] = result[j];
			result[j] = tmp;
		}
		return result;
	}

	std::wstring GeneratePassphrase(int wordCount)
	{
		if (wordCount < 4)
			wordCount = 4;

		std::wstring result;
		for (int i = 0; i < wordCount; ++i)
		{
			uint32_t idx = 0;
			if (!RandomBelow((uint32_t)kWordCount, idx))
				return L"";
			if (i > 0)
				result += L"-";
			result += kWords[idx];
		}
		return result;
	}

	int EstimateStrength(const std::wstring& password)
	{
		if (password.empty())
			return 0;

		int score = 0;
		int len = (int)password.size();

		// Length contribution (up to 40 points)
		if (len >= 20) score += 40;
		else if (len >= 16) score += 30;
		else if (len >= 12) score += 20;
		else if (len >= 8) score += 10;
		else score += len * 2;

		// Character diversity (up to 30 points)
		bool hasUpper = false, hasLower = false, hasDigit = false, hasSymbol = false;
		std::wstring lower;
		lower.reserve(len);
		for (wchar_t c : password)
		{
			if (c >= L'A' && c <= L'Z') hasUpper = true;
			else if (c >= L'a' && c <= L'z') hasLower = true;
			else if (c >= L'0' && c <= L'9') hasDigit = true;
			else hasSymbol = true;
			lower += ToLowerAscii(c);
		}
		int diversity = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
		score += diversity * 7;
		if (diversity == 4) score += 2;

		// Entropy estimate (up to 30 points) using actual Symbols length.
		int charsetSize = 0;
		if (hasUpper) charsetSize += 26;
		if (hasLower) charsetSize += 26;
		if (hasDigit) charsetSize += 10;
		if (hasSymbol) charsetSize += (int)Symbols.size();
		double entropyBits = len * (charsetSize > 0 ? log2((double)charsetSize) : 0.0);
		if (entropyBits >= 128) score += 30;
		else if (entropyBits >= 80) score += 20;
		else if (entropyBits >= 60) score += 10;
		else score += (int)(entropyBits / 4);

		// Penalties for predictable patterns:
		// 1) Repeated character runs (3+ identical consecutive characters).
		int repeatPenalty = 0;
		int runLen = 1;
		for (int i = 1; i < len; ++i)
		{
			if (password[i] == password[i - 1])
			{
				++runLen;
				if (runLen >= 3)
					repeatPenalty += (runLen == 3) ? 10 : 4;
			}
			else
			{
				runLen = 1;
			}
		}
		if (repeatPenalty > 45) repeatPenalty = 45;
		score -= repeatPenalty;

		// 2) Sequential ASCII runs (e.g. "abc", "123", "cba", "987").
		int seqPenalty = 0;
		int seqLen = 1;
		int prevDir = 0;
		for (int i = 1; i < len; ++i)
		{
			int diff = (int)lower[i] - (int)lower[i - 1];
			bool isAlnumPair =
				((lower[i] >= L'a' && lower[i] <= L'z' && lower[i - 1] >= L'a' && lower[i - 1] <= L'z') ||
				 (lower[i] >= L'0' && lower[i] <= L'9' && lower[i - 1] >= L'0' && lower[i - 1] <= L'9'));
			if (isAlnumPair && (diff == 1 || diff == -1))
			{
				if (diff == prevDir)
					++seqLen;
				else
				{
					prevDir = diff;
					seqLen = 2;
				}
				if (seqLen >= 3)
					seqPenalty += (seqLen == 3) ? 10 : 3;
			}
			else
			{
				prevDir = 0;
				seqLen = 1;
			}
		}
		if (seqPenalty > 35) seqPenalty = 35;
		score -= seqPenalty;

		// 3) Common weak substrings.
		static const wchar_t* const kWeakPatterns[] = {
			L"password", L"passw0rd", L"qwerty", L"123456", L"admin",
			L"letmein", L"welcome", L"iloveyou", L"monkey", L"dragon"
		};
		for (const wchar_t* pat : kWeakPatterns)
		{
			if (lower.find(pat) != std::wstring::npos)
			{
				score -= 25;
				break;
			}
		}

		SecureZeroMemory(&lower[0], lower.size() * sizeof(wchar_t));
		if (score < 0) return 0;
		if (score > 100) return 100;
		return score;
	}
}
