/* Blooket-Hybrid Crisp Cartoon Flat-Vector SVG Character Generator for TempleQuiz Pro */
(function () {
  var INK = '#1e293b';
  var INK_W = '2.0';

  function esc(s) {
    return String(s || '').replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }

  function hexToRgb(hex) {
    var h = String(hex || '#16a34a').replace('#', '').trim();
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    if (!/^[0-9a-fA-F]{6}$/.test(h)) h = '16a34a';
    var n = parseInt(h, 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  }

  function shade(hex, amt) {
    var c = hexToRgb(hex);
    var clamp = function (v) { return Math.max(0, Math.min(255, Math.round(v))); };
    return 'rgb(' + clamp(c.r + amt) + ',' + clamp(c.g + amt) + ',' + clamp(c.b + amt) + ')';
  }

  function hasTok(s, pattern) {
    return new RegExp('(?:^|[^a-z0-9])(?:' + pattern + ')(?:$|[^a-z0-9])').test(s);
  }

  function pickArchetype(id) {
    var s = String(id || '').toLowerCase();
    // 0. Cool Cartoon People & Cute Cartoon Blooks
    if (hasTok(s, 'toast')) return 'toast';
    if (hasTok(s, 'boba')) return 'boba';
    if (hasTok(s, 'mouse')) return 'mouse';
    if (hasTok(s, 'sloth')) return 'sloth';
    if (hasTok(s, 'pug')) return 'pug';
    if (hasTok(s, 'skater')) return 'person_skater';
    if (hasTok(s, 'gamer')) return 'person_gamer';
    if (hasTok(s, 'dj')) return 'person_dj';
    if (hasTok(s, 'artist')) return 'person_artist';
    if (hasTok(s, 'chef')) return 'person_chef';
    if (hasTok(s, 'rockstar|punk')) return 'person_rockstar';
    if (hasTok(s, 'anime_samurai')) return 'person_samurai';
    if (hasTok(s, 'space_captain|captain')) return 'person_captain';
    if (hasTok(s, 'hacker')) return 'person_hacker';
    if (hasTok(s, 'idol')) return 'person_idol';

    // 1. Plain blocks & elemental golems/plants/slimes
    if (hasTok(s, 'plain_gray|plain_stone|stone|rock|plain_block')) return 'stone';
    if (hasTok(s, 'golem')) return 'golem';
    if (hasTok(s, 'cactus')) return 'cactus';
    if (hasTok(s, 'slime|jelly|blob')) return 'slime';
    if (hasTok(s, 'frog|toad')) return 'frog';
    if (hasTok(s, 'turtle|tortoise')) return 'turtle';
    if (hasTok(s, 'ghost|ghosty|phantom')) return 'ghost';

    // 2. Insects & arachnids/crustaceans
    if (hasTok(s, 'badger')) return 'badger';
    if (hasTok(s, 'bee|wasp|hornet|bumble')) return 'bee';
    if (hasTok(s, 'butterfly|moth|fairy')) return 'butterfly';
    if (hasTok(s, 'scarab|beetle')) return 'scarab';

    // 3. Aquatic creatures
    if (hasTok(s, 'crab')) return 'crab';
    if (hasTok(s, 'seahorse')) return 'seahorse';
    if (hasTok(s, 'octopus|kraken|squid')) return 'octopus';
    if (hasTok(s, 'shark|whale|dolphin|koi|leviathan|fish')) return 'aquatic';

    // 4. Birds
    if (hasTok(s, 'penguin')) return 'penguin';
    if (hasTok(s, 'owl')) return 'owl';
    if (hasTok(s, 'peacock')) return 'peacock';
    if (hasTok(s, 'phoenix')) return 'phoenix';
    if (hasTok(s, 'kiwi')) return 'kiwi';
    if (hasTok(s, 'duck|chick|falcon|eagle|swan|parrot|bird|hawk|raven|crow')) return 'bird';
    if (hasTok(s, 'bat')) return 'bat';

    // 5. Small mammals, marsupials, amphibians & pandas
    if (hasTok(s, 'bunny|rabbit|hare')) return 'bunny';
    if (hasTok(s, 'hamster')) return 'hamster';
    if (hasTok(s, 'squirrel')) return 'squirrel';
    if (hasTok(s, 'capybara')) return 'capybara';
    if (hasTok(s, 'koala')) return 'koala';
    if (hasTok(s, 'otter')) return 'otter';
    if (hasTok(s, 'axolotl')) return 'axolotl';
    if (hasTok(s, 'red_panda')) return 'red_panda';
    if (hasTok(s, 'raccoon')) return 'raccoon';
    if (hasTok(s, 'panda')) return 'panda';
    if (hasTok(s, 'monkey|ape|chimp')) return 'monkey';
    if (hasTok(s, 'elephant|mammoth')) return 'elephant';

    // 6. Hooved, horned & mythical mammals
    if (hasTok(s, 'unicorn')) return 'unicorn';
    if (hasTok(s, 'pegasus')) return 'pegasus';
    if (hasTok(s, 'deer|stag')) return 'deer';
    if (hasTok(s, 'sheep|alpaca|lamb')) return 'sheep';
    if (hasTok(s, 'ram|goat')) return 'ram';
    if (hasTok(s, 'bull|ox|cow')) return 'bull';

    // 7. Felines & canines
    if (hasTok(s, 'griffin|gryphon')) return 'griffin';
    if (hasTok(s, 'lion')) return 'lion';
    if (hasTok(s, 'cat|tiger|panther|lynx|cheetah|leopard|jaguar')) return 'feline';
    if (hasTok(s, 'fox')) return 'fox';
    if (hasTok(s, 'wolf|jackal')) return 'wolf';
    if (hasTok(s, 'dog|shiba|hound|corgi|husky')) return 'canine';

    // 8. Reptiles, dinosaurs, oni & dragons
    if (hasTok(s, 'dino|rex|raptor|triceratops')) return 'dino';
    if (hasTok(s, 'cobra|snake|viper|python')) return 'cobra';
    if (hasTok(s, 'chameleon|salamander|lizard|gecko|iguana|crocodile|gator')) return 'reptile';
    if (hasTok(s, 'oni|demon')) return 'oni';
    if (hasTok(s, 'dragon|naga|wyvern|hydra|drake')) return 'dragon';
    if (hasTok(s, 'yeti')) return 'yeti';
    if (hasTok(s, 'bear')) return 'bear';

    // 9. Characters, warriors, royalty & fantasy humanoids
    if (hasTok(s, 'sphinx')) return 'sphinx';
    if (hasTok(s, 'ninja')) return 'ninja';
    if (hasTok(s, 'knight|paladin')) return 'knight';
    if (hasTok(s, 'wizard|witch|mage')) return 'wizard';
    if (hasTok(s, 'explorer')) return 'explorer';
    if (hasTok(s, 'seraph|angel|valkyrie')) return 'seraph';
    if (hasTok(s, 'king|crown|monarch|god|pharaoh|emperor')) return 'royal';

    // 10. Cute cartoons & cosmic shapes
    if (hasTok(s, 'cloud')) return 'cloud_cute';
    if (hasTok(s, 'smiling_star|star')) return 'star_cute';
    if (hasTok(s, 'mochi')) return 'mochi';
    if (hasTok(s, 'hero')) return 'hero';
    if (hasTok(s, 'supernova|sun|nova')) return 'sun_core';

    // 11. Cyber / sci-fi
    if (hasTok(s, 'alien|ufo')) return 'alien';
    if (hasTok(s, 'astronaut')) return 'astronaut';
    if (hasTok(s, 'bot|robot|cyber|mecha|arcade|quantum|astro|neon|plasma|laser|galaxy|moon|comet')) return 'cyber';

    return 'bear';
  }

  var _suppressDefaultMouth = false;

  function mouthPath(d, strokeW, color) {
    if (_suppressDefaultMouth) return '';
    return '<path d="' + d + '" stroke="' + (color || INK) + '" stroke-width="' + (strokeW || '2.2') + '" fill="none" stroke-linecap="round"/>';
  }

  function smile(y, strokeW) {
    return mouthPath('M42,' + y + ' Q50,' + (y + 7) + ' 58,' + y, strokeW || '2.3');
  }

  function wMouth(y) {
    return mouthPath('M40,' + y + ' Q45,' + (y + 5) + ' 50,' + y + ' Q55,' + (y + 5) + ' 60,' + y, '2.2');
  }

  function crownSvg(yShift) {
    var y = yShift || 0;
    return (
      '<polygon points="24,' + (19 + y) + ' 28,' + (4 + y) + ' 40,' + (13 + y) + ' 50,' + (2 + y) + ' 60,' + (13 + y) + ' 72,' + (4 + y) + ' 76,' + (19 + y) + '" fill="#fbbf24" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
      '<circle cx="50" cy="' + (12 + y) + '" r="3" fill="#ef4444" stroke="' + INK + '" stroke-width="1.1"/>' +
      '<circle cx="35" cy="' + (15 + y) + '" r="2.3" fill="#38bdf8" stroke="' + INK + '" stroke-width="1"/>' +
      '<circle cx="65" cy="' + (15 + y) + '" r="2.3" fill="#38bdf8" stroke="' + INK + '" stroke-width="1"/>'
    );
  }

  function blookCheeks() {
    return (
      '<ellipse cx="19.0" cy="66.5" rx="6.6" ry="4.4" fill="#fb7185" opacity="0.58"/>' +
      '<ellipse cx="81.0" cy="66.5" rx="6.6" ry="4.4" fill="#fb7185" opacity="0.58"/>'
    );
  }

  function blookBrow(browColor, customBrow) {
    if (customBrow) return customBrow;
    return (
      '<path d="M21.5,33.5 Q29.5,29.8 37.5,33.5" stroke="' + browColor + '" stroke-width="2.0" fill="none" stroke-linecap="round" opacity="0.72"/>' +
      '<path d="M62.5,33.5 Q70.5,29.8 78.5,33.5" stroke="' + browColor + '" stroke-width="2.0" fill="none" stroke-linecap="round" opacity="0.72"/>'
    );
  }

  function blookEyes(optEyes, customEyes, browSvg, showCheeks, browColor) {
    var cheeks = showCheeks ? blookCheeks() : '';
    var lidFill = browColor || '#0f172a';
    if (optEyes === 'happy') {
      return (
        '<path d="M18.5,54 Q29.5,40.5 40.5,54" stroke="' + INK + '" stroke-width="4.2" fill="none" stroke-linecap="round"/>' +
        '<path d="M59.5,54 Q70.5,40.5 81.5,54" stroke="' + INK + '" stroke-width="4.2" fill="none" stroke-linecap="round"/>' +
        cheeks
      );
    }
    if (optEyes === 'cool') {
      return (
        '<circle cx="29.5" cy="48.5" r="12.2" fill="' + lidFill + '" opacity="0.22"/>' +
        '<circle cx="70.5" cy="48.5" r="12.2" fill="' + lidFill + '" opacity="0.22"/>' +
        '<ellipse cx="29.5" cy="53" rx="12" ry="10.2" fill="#ffffff"/>' +
        '<ellipse cx="70.5" cy="53" rx="12" ry="10.2" fill="#ffffff"/>' +
        '<circle cx="30.5" cy="54" r="6.8" fill="#27272a"/>' +
        '<circle cx="69.5" cy="54" r="6.8" fill="#27272a"/>' +
        '<circle cx="33.8" cy="51" r="3.6" fill="#ffffff"/>' +
        '<circle cx="72.8" cy="51" r="3.6" fill="#ffffff"/>' +
        '<circle cx="27.5" cy="56.8" r="1.8" fill="#ffffff"/>' +
        '<circle cx="66.5" cy="56.8" r="1.8" fill="#ffffff"/>' +
        '<path d="M17.5,46 Q29.5,41.5 41.5,47" stroke="' + INK + '" stroke-width="3.6" fill="none" stroke-linecap="round"/>' +
        '<path d="M58.5,47 Q70.5,41.5 82.5,46" stroke="' + INK + '" stroke-width="3.6" fill="none" stroke-linecap="round"/>' +
        cheeks
      );
    }
    if (optEyes === 'star') {
      return (
        '<polygon points="29.5,39.5 33.1,47.7 42.1,48.3 35.1,54.1 37.5,62.9 29.5,58.1 21.5,62.9 23.9,54.1 16.9,48.3 25.9,47.7" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="70.5,39.5 74.1,47.7 83.1,48.3 76.1,54.1 78.5,62.9 70.5,58.1 62.5,62.9 64.9,54.1 57.9,48.3 66.9,47.7" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<circle cx="29.5" cy="51.2" r="2.6" fill="#ffffff"/>' +
        '<circle cx="70.5" cy="51.2" r="2.6" fill="#ffffff"/>' +
        cheeks
      );
    }
    if (customEyes) {
      return customEyes + cheeks;
    }
    return (
      '<circle cx="29.5" cy="48.5" r="14.2" fill="' + lidFill + '" opacity="0.24"/>' +
      '<circle cx="70.5" cy="48.5" r="14.2" fill="' + lidFill + '" opacity="0.24"/>' +
      '<circle cx="29.5" cy="53" r="14" fill="#ffffff"/>' +
      '<circle cx="70.5" cy="53" r="14" fill="#ffffff"/>' +
      '<circle cx="30.5" cy="54" r="8.4" fill="#27272a"/>' +
      '<circle cx="69.5" cy="54" r="8.4" fill="#27272a"/>' +
      '<circle cx="34.5" cy="50.2" r="4.5" fill="#ffffff"/>' +
      '<circle cx="73.5" cy="50.2" r="4.5" fill="#ffffff"/>' +
      '<circle cx="27.0" cy="57.4" r="2.1" fill="#ffffff"/>' +
      '<circle cx="66.0" cy="57.4" r="2.1" fill="#ffffff"/>' +
      browSvg +
      cheeks
    );
  }

  function blookBody(gid, bodyFill, bodyLight, underBevel, darkColor) {
    var edgeStroke = darkColor || shade(bodyFill, -36);
    return (
      '<defs><clipPath id="' + gid + '"><rect x="10" y="14" width="80" height="80" rx="21"/></clipPath></defs>' +
      '<g clip-path="url(#' + gid + ')">' +
        '<rect x="10" y="14" width="80" height="80" rx="21" fill="' + bodyFill + '"/>' +
        '<path d="M10,23 Q50,11 90,23 L90,41 Q50,32 10,41 Z" fill="' + bodyLight + '" opacity="0.42"/>' +
        '<ellipse cx="30" cy="21.5" rx="9.5" ry="2.4" fill="#ffffff" opacity="0.38"/>' +
        underBevel +
        // Iconic Blooket 3-segment bottom bevel strip + soft curved center chin arch
        '<rect x="10" y="81" width="20" height="14" fill="#0f172a" opacity="0.14"/>' +
        '<rect x="70" y="81" width="20" height="14" fill="#0f172a" opacity="0.14"/>' +
        '<rect x="30" y="81" width="40" height="14" fill="#0f172a" opacity="0.24"/>' +
        '<path d="M30,81 Q50,66 70,81 Z" fill="#0f172a" opacity="0.12"/>' +
      '</g>' +
      '<rect x="10" y="14" width="80" height="80" rx="21" fill="none" stroke="' + edgeStroke + '" stroke-opacity="0.45" stroke-width="2.1"/>'
    );
  }

  function blookFace(faceExtras, eyesHtml, customMouth, customGlasses) {
    return faceExtras + eyesHtml + customMouth + customGlasses;
  }

  var _uid = 0;
  window.renderBlookSvg = function (id, color, sizePx, accEmoji, auraCss, customOpts) {
    var sz = Number(sizePx) || 56;
    var savedCustom = null;
    try {
      if (typeof localStorage !== 'undefined' && id) {
        var rawCustoms = localStorage.getItem('quizhub_blook_customs');
        if (rawCustoms) {
          var parsedCustoms = JSON.parse(rawCustoms);
          if (parsedCustoms && typeof parsedCustoms === 'object' && parsedCustoms[id]) {
            savedCustom = parsedCustoms[id];
          }
        }
      }
    } catch (e) {}

    var opts = (customOpts && typeof customOpts === 'object') ? customOpts : (savedCustom || {});
    var effectiveColor = (!customOpts && savedCustom && /^#[0-9a-fA-F]{3,6}$/.test(String(savedCustom.color || '')))
      ? savedCustom.color
      : ((opts.color && /^#[0-9a-fA-F]{3,6}$/.test(String(opts.color))) ? opts.color : color);
    var base = /^#[0-9a-fA-F]{3,6}$/.test(String(effectiveColor || '')) ? effectiveColor : '#22c55e';
    var dark = shade(base, -34);
    var deeper = shade(base, -56);
    var light = shade(base, 40);
    var muzzle = shade(base, 112);
    var sId = String(id || '').toLowerCase();
    var arch = pickArchetype(id);
    var gid = 'blk_' + (++_uid);
    var isPerson = arch.indexOf('person_') === 0;
    var skin = '#ffdbb5';
    var skinLight = '#ffecd6';

    var topFeatures = '';
    var underBevel = '';
    var faceExtras = '';
    var brow = '';
    var customEyes = '';
    var showCheeks = true;
    var suppressDefaultBrow = false;

    var optMouth = String(opts.mouth || '');
    var hasCustomMouth = optMouth === 'smile' || optMouth === 'smirk' || optMouth === 'cat' || optMouth === 'open';
    var _suppressDefaultMouth = hasCustomMouth;

    if (arch === 'person_skater') {
      topFeatures =
        '<path d="M14,31 Q16,7 50,7 Q84,7 86,31 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M56,21 L92,23 Q95,29 84,32 L56,30 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M24,17 Q50,11 72,17" stroke="' + light + '" stroke-width="2.2" fill="none" stroke-linecap="round"/>';
      underBevel =
        '<path d="M12,30 Q30,21 46,31 Q58,23 88,31 L88,16 L12,16 Z" fill="#451a03"/>';
      faceExtras = mouthPath('M39,71 Q52,78 63,69', '2.5');
      brow = '<path d="M22,34.5 Q29.5,31 37,34.5" stroke="#451a03" stroke-width="2.4" fill="none" stroke-linecap="round"/><path d="M63,34.5 Q70.5,31 78,34.5" stroke="#451a03" stroke-width="2.4" fill="none" stroke-linecap="round"/>';
    } else if (arch === 'person_gamer') {
      topFeatures =
        '<path d="M12,48 Q10,6 50,6 Q90,6 88,48" stroke="' + INK + '" stroke-width="8" fill="none" stroke-linecap="round"/>' +
        '<path d="M12,48 Q10,6 50,6 Q90,6 88,48" stroke="' + base + '" stroke-width="4.4" fill="none" stroke-linecap="round"/>' +
        '<rect x="3" y="38" width="12" height="26" rx="6" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<rect x="6" y="43" width="4" height="16" rx="2" fill="#22d3ee"/>' +
        '<rect x="85" y="38" width="12" height="26" rx="6" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<rect x="90" y="43" width="4" height="16" rx="2" fill="#22d3ee"/>';
      underBevel =
        '<path d="M12,34 Q28,15 52,17 Q74,14 88,34 Q72,25 56,29 Q40,23 12,34 Z" fill="#1e1b4b"/>';
      faceExtras =
        '<path d="M84,60 Q76,74 56,74" stroke="' + INK + '" stroke-width="2.6" fill="none" stroke-linecap="round"/>' +
        '<circle cx="55" cy="74" r="3.5" fill="#22d3ee" stroke="' + INK + '" stroke-width="1.5"/>' +
        mouthPath('M40,70 Q50,76.5 60,70', '2.5');
    } else if (arch === 'person_dj') {
      topFeatures =
        '<path d="M14,29 Q18,9 50,9 Q82,9 86,29 Z" fill="#18181b" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<rect x="3" y="40" width="11" height="24" rx="5.5" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<rect x="86" y="40" width="11" height="24" rx="5.5" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<path d="M12,28 Q50,17 88,28 L88,16 L12,16 Z" fill="#27272a"/>';
      faceExtras = mouthPath('M39,71 Q50,77.5 61,70', '2.5');
      customEyes =
        '<rect x="15" y="40" width="31" height="21" rx="7" fill="#18181b" stroke="' + INK + '" stroke-width="1.8"/>' +
        '<rect x="54" y="40" width="31" height="21" rx="7" fill="#18181b" stroke="' + INK + '" stroke-width="1.8"/>' +
        '<rect x="45" y="47" width="10" height="5" rx="2" fill="#18181b"/>' +
        '<path d="M21,45 L33,45" stroke="' + light + '" stroke-width="3" stroke-linecap="round"/>' +
        '<path d="M60,45 L72,45" stroke="' + light + '" stroke-width="3" stroke-linecap="round"/>';
    } else if (arch === 'person_artist') {
      topFeatures =
        '<path d="M12,33 Q16,6 50,6 Q84,6 88,33 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<rect x="10" y="24" width="80" height="11" rx="5.5" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="6" r="6" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      faceExtras = mouthPath('M40,70 Q50,77 60,70', '2.5');
    } else if (arch === 'person_chef') {
      topFeatures =
        '<circle cx="32" cy="14" r="13" fill="#ffffff" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="10" r="15" fill="#ffffff" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="68" cy="14" r="13" fill="#ffffff" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="32" cy="15" r="11" fill="#ffffff"/>' +
        '<circle cx="50" cy="11" r="13" fill="#ffffff"/>' +
        '<circle cx="68" cy="15" r="11" fill="#ffffff"/>' +
        '<rect x="20" y="17" width="60" height="13" rx="4" fill="#f1f5f9" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<rect x="21" y="25" width="58" height="4" fill="' + base + '"/>';
      faceExtras =
        '<path d="M34,67 Q42,61 50,66 Q58,61 66,67 Q58,72 50,69 Q42,72 34,67 Z" fill="#451a03" stroke="' + INK + '" stroke-width="1.4" stroke-linejoin="round"/>' +
        mouthPath('M43,74 Q50,78 57,74', '2.3');
    } else if (arch === 'person_rockstar') {
      topFeatures =
        '<polygon points="22,24 32,2 44,20 52,0 62,20 74,4 78,24" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="34,19 50,5 66,19" fill="' + light + '"/>';
      faceExtras =
        '<polygon points="18,40 24,45 18,50" fill="' + base + '" opacity="0.55"/>' +
        mouthPath('M39,71 Q50,78 62,69', '2.5');
      brow = '<path d="M21,35.5 L39,38.5" stroke="' + INK + '" stroke-width="2.8" stroke-linecap="round"/><path d="M79,35.5 L61,38.5" stroke="' + INK + '" stroke-width="2.8" stroke-linecap="round"/>';
    } else if (arch === 'person_samurai') {
      topFeatures =
        '<path d="M42,18 Q50,0 64,6 Q58,14 58,19 Z" fill="#18181b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M86,25 L98,19 L96,29 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M86,30 L97,35 L92,40 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel =
        '<rect x="12" y="23" width="76" height="10" fill="' + base + '"/>' +
        '<line x1="12" y1="33" x2="88" y2="33" stroke="' + INK + '" stroke-width="1.6"/>';
      faceExtras =
        '<circle cx="50" cy="28" r="3.6" fill="#fde047" stroke="' + INK + '" stroke-width="1.3"/>' +
        mouthPath('M42,72 Q50,76 58,72', '2.5');
      brow = '<path d="M21,37 L39,40" stroke="' + INK + '" stroke-width="2.8" stroke-linecap="round"/><path d="M79,37 L61,40" stroke="' + INK + '" stroke-width="2.8" stroke-linecap="round"/>';
    } else if (arch === 'person_captain') {
      topFeatures =
        '<path d="M14,27 Q20,6 50,6 Q80,6 86,27 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<rect x="13" y="22" width="74" height="8" rx="4" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<polygon points="50,9 53,15 59,15 54,19 56,24 50,21 44,24 46,19 41,15 47,15" fill="#fde047" stroke="' + INK + '" stroke-width="1.2" stroke-linejoin="round"/>';
      faceExtras = mouthPath('M40,70 Q50,76.5 60,70', '2.5');
    } else if (arch === 'person_hacker') {
      topFeatures =
        '<path d="M9,54 Q7,7 50,7 Q93,7 91,54 L86,25 Q50,14 14,25 Z" fill="' + INK + '"/>';
      faceExtras = mouthPath('M40,71 Q50,76 60,71', '2.5');
      showCheeks = false;
      customEyes =
        '<rect x="15" y="39" width="70" height="23" rx="11" fill="' + INK + '" stroke="#334155" stroke-width="1.6"/>' +
        '<rect x="23" y="46.5" width="18" height="7" rx="3.5" fill="#22c55e"/>' +
        '<rect x="59" y="46.5" width="18" height="7" rx="3.5" fill="#22c55e"/>' +
        '<rect x="26" y="48" width="7" height="2.5" rx="1" fill="#bbf7d0"/>' +
        '<rect x="62" y="48" width="7" height="2.5" rx="1" fill="#bbf7d0"/>';
    } else if (arch === 'person_idol') {
      topFeatures =
        '<circle cx="19" cy="17" r="12" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="81" cy="17" r="12" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="19" cy="17" r="5" fill="' + light + '"/>' +
        '<circle cx="81" cy="17" r="5" fill="' + light + '"/>';
      underBevel =
        '<path d="M12,33 Q30,14 50,23 Q70,14 88,33 Q70,25 50,29 Q30,25 12,33 Z" fill="' + base + '"/>';
      faceExtras =
        '<circle cx="24" cy="26" r="3.2" fill="#fde047" stroke="' + INK + '" stroke-width="1.2"/>' +
        '<circle cx="76" cy="26" r="3.2" fill="#fde047" stroke="' + INK + '" stroke-width="1.2"/>' +
        mouthPath('M41,70 Q50,77 59,70', '2.6', '#e11d48');
    } else if (arch === 'toast') {
      topFeatures =
        '<path d="M10,23 Q12,7 50,7 Q88,7 90,23 Q90,32 86,34 L14,34 Q10,32 10,23 Z" fill="#b45309" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<rect x="35" y="18" width="30" height="15" rx="5" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<rect x="17" y="21" width="66" height="66" rx="16" fill="' + light + '" opacity="0.28"/>';
      faceExtras = smile(70);
    } else if (arch === 'boba') {
      topFeatures =
        '<rect x="44" y="1" width="12" height="21" rx="4" transform="rotate(-12 50 11)" fill="#f43f5e" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="50" cy="18" rx="38" ry="7.5" fill="#ffffff" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<circle cx="27" cy="77" r="5.2" fill="#1e293b" stroke="' + INK + '" stroke-width="1.4"/>' +
        '<circle cx="42" cy="81" r="5.2" fill="#1e293b" stroke="' + INK + '" stroke-width="1.4"/>' +
        '<circle cx="58" cy="81" r="5.2" fill="#1e293b" stroke="' + INK + '" stroke-width="1.4"/>' +
        '<circle cx="73" cy="77" r="5.2" fill="#1e293b" stroke="' + INK + '" stroke-width="1.4"/>' +
        '<circle cx="25.5" cy="75.5" r="1.4" fill="#ffffff" opacity="0.6"/>' +
        '<circle cx="40.5" cy="79.5" r="1.4" fill="#ffffff" opacity="0.6"/>' +
        '<circle cx="56.5" cy="79.5" r="1.4" fill="#ffffff" opacity="0.6"/>' +
        '<circle cx="71.5" cy="75.5" r="1.4" fill="#ffffff" opacity="0.6"/>';
      faceExtras = smile(69);
    } else if (arch === 'mouse') {
      topFeatures =
        '<circle cx="18" cy="19" r="14" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="18" cy="19" r="8" fill="#fda4af"/>' +
        '<circle cx="82" cy="19" r="14" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="82" cy="19" r="8" fill="#fda4af"/>';
      underBevel = '<ellipse cx="50" cy="73" rx="20" ry="11" fill="' + muzzle + '" opacity="0.6"/>';
      faceExtras =
        '<ellipse cx="50" cy="64" rx="5.5" ry="4" fill="#f43f5e" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<path d="M14,62 L27,64 M14,68 L27,68 M86,62 L73,64 M86,68 L73,68" stroke="' + INK + '" stroke-width="1.6" stroke-linecap="round"/>' +
        wMouth(70);
    } else if (arch === 'sloth') {
      topFeatures = '<path d="M38,16 Q50,5 62,16" stroke="' + INK + '" stroke-width="3.2" fill="none" stroke-linecap="round"/>';
      underBevel =
        '<ellipse cx="50" cy="56" rx="33" ry="26" fill="' + muzzle + '"/>' +
        '<ellipse cx="29.5" cy="52" rx="13.5" ry="15" transform="rotate(-12 29.5 52)" fill="' + dark + '"/>' +
        '<ellipse cx="70.5" cy="52" rx="13.5" ry="15" transform="rotate(12 70.5 52)" fill="' + dark + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="63" rx="6" ry="4.2" fill="' + INK + '"/>' +
        smile(70);
    } else if (arch === 'pug') {
      topFeatures =
        '<path d="M12,25 Q4,27 8,47 Q14,51 18,37 Z" fill="#1e293b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M88,25 Q96,27 92,47 Q86,51 82,37 Z" fill="#1e293b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="67" rx="21" ry="14" fill="#334155"/>';
      faceExtras =
        '<ellipse cx="50" cy="61" rx="6.5" ry="4.5" fill="' + INK + '"/>' +
        '<path d="M44,71 Q50,81 56,71 Z" fill="#fb7185" stroke="' + INK + '" stroke-width="1.6" stroke-linejoin="round"/>';
    } else if (arch === 'stone') {
      underBevel =
        '<path d="M18,32 L30,36 L26,44" stroke="' + deeper + '" stroke-width="2" fill="none" opacity="0.48" stroke-linecap="round"/>' +
        '<path d="M74,64 L82,68" stroke="' + deeper + '" stroke-width="2" fill="none" opacity="0.45" stroke-linecap="round"/>' +
        '<circle cx="26" cy="75" r="2.4" fill="' + dark + '" opacity="0.5"/>' +
        '<circle cx="72" cy="29" r="2" fill="' + dark + '" opacity="0.45"/>' +
        '<circle cx="68" cy="76" r="1.8" fill="' + light + '" opacity="0.6"/>';
      faceExtras = smile(70);
    } else if (arch === 'golem') {
      topFeatures =
        '<polygon points="22,20 15,5 34,18" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="40,18 50,2 60,18" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="78,20 85,5 66,18" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="13,44 4,52 13,62" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="87,44 96,52 87,62" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      faceExtras =
        '<polygon points="50,22 55,29 50,36 45,29" fill="#38bdf8" stroke="' + INK + '" stroke-width="1.5"/>' +
        mouthPath('M32,73 L40,69 L46,74 L54,74 L60,69 L68,73', '2.3', INK);
      brow = '<path d="M21,36 L39,40" stroke="' + INK + '" stroke-width="2.8" stroke-linecap="round"/><path d="M79,36 L61,40" stroke="' + INK + '" stroke-width="2.8" stroke-linecap="round"/>';
    } else if (arch === 'cactus') {
      topFeatures =
        '<path d="M13,45 Q2,45 3,31 Q3,23 10,23 Q15,23 15,33 L15,56 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<path d="M87,45 Q98,45 97,31 Q97,23 90,23 Q85,23 85,33 L85,56 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="44" cy="13" r="5" fill="#fb7185" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<circle cx="56" cy="13" r="5" fill="#fb7185" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<circle cx="50" cy="8" r="5.5" fill="#f43f5e" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<circle cx="50" cy="13" r="3" fill="#fde047"/>';
      underBevel =
        '<line x1="27" y1="18" x2="27" y2="90" stroke="' + dark + '" stroke-width="1.8" opacity="0.35"/>' +
        '<line x1="50" y1="18" x2="50" y2="90" stroke="' + dark + '" stroke-width="1.8" opacity="0.35"/>' +
        '<line x1="73" y1="18" x2="73" y2="90" stroke="' + dark + '" stroke-width="1.8" opacity="0.35"/>';
      faceExtras =
        '<line x1="6" y1="29" x2="10" y2="29" stroke="' + muzzle + '" stroke-width="1.6" stroke-linecap="round"/>' +
        '<line x1="90" y1="29" x2="94" y2="29" stroke="' + muzzle + '" stroke-width="1.6" stroke-linecap="round"/>' +
        smile(70);
    } else if (arch === 'slime') {
      topFeatures =
        '<circle cx="34" cy="16" r="8" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="54" cy="13" r="10" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="71" cy="17" r="6.5" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<path d="M12,28 Q26,40 32,29 Q40,44 49,31 Q58,41 66,29 Q74,38 88,27 L88,16 L12,16 Z" fill="' + light + '" opacity="0.6"/>' +
        '<circle cx="24" cy="75" r="4" fill="#ffffff" opacity="0.45"/>' +
        '<circle cx="75" cy="71" r="3" fill="#ffffff" opacity="0.45"/>' +
        '<circle cx="68" cy="78" r="2" fill="#ffffff" opacity="0.45"/>';
      faceExtras = smile(69);
    } else if (arch === 'frog') {
      topFeatures =
        '<circle cx="31" cy="19" r="12" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="31" cy="17" r="6" fill="' + light + '"/>' +
        '<circle cx="69" cy="19" r="12" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="69" cy="17" r="6" fill="' + light + '"/>';
      underBevel = '<ellipse cx="50" cy="75" rx="26" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="45" cy="63" r="1.8" fill="' + INK + '" opacity="0.7"/><circle cx="55" cy="63" r="1.8" fill="' + INK + '" opacity="0.7"/>' +
        mouthPath('M35,69 Q50,79 65,69', '2.4');
    } else if (arch === 'turtle') {
      topFeatures =
        '<path d="M6,66 Q2,18 50,10 Q98,18 94,66 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<path d="M32,13 L42,19 L58,19 L68,13" stroke="' + light + '" stroke-width="2" fill="none" opacity="0.75"/>';
      underBevel =
        '<ellipse cx="50" cy="74" rx="22" ry="12" fill="' + muzzle + '"/>' +
        '<circle cx="23" cy="29" r="2.5" fill="' + light + '" opacity="0.65"/><circle cx="77" cy="31" r="2" fill="' + light + '" opacity="0.65"/>';
      faceExtras = smile(69);
    } else if (arch === 'ghost') {
      topFeatures =
        '<path d="M44,18 Q50,3 61,9 Q54,14 58,18 Z" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<ellipse cx="10" cy="54" rx="7" ry="11" transform="rotate(-18 10 54)" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="90" cy="54" rx="7" ry="11" transform="rotate(18 90 54)" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="26" cy="91" r="8.5" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="92" r="9.5" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="74" cy="91" r="8.5" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="71" rx="18" ry="11" fill="#ffffff" opacity="0.42"/>';
      faceExtras = _suppressDefaultMouth ? '' : (
        '<ellipse cx="50" cy="70" rx="5.5" ry="6.2" fill="' + INK + '"/>' +
        '<ellipse cx="48.5" cy="68" rx="1.6" ry="2" fill="#ffffff" opacity="0.5"/>'
      );
    } else if (arch === 'bee') {
      topFeatures =
        '<ellipse cx="20" cy="22" rx="16" ry="11" transform="rotate(-28 20 22)" fill="#e0f2fe" stroke="' + INK + '" stroke-width="' + INK_W + '" opacity="0.95"/>' +
        '<ellipse cx="80" cy="22" rx="16" ry="11" transform="rotate(28 80 22)" fill="#e0f2fe" stroke="' + INK + '" stroke-width="' + INK_W + '" opacity="0.95"/>' +
        '<path d="M38,17 Q33,5 27,7" stroke="' + INK + '" stroke-width="2.4" fill="none" stroke-linecap="round"/>' +
        '<circle cx="27" cy="7" r="3.6" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<path d="M62,17 Q67,5 73,7" stroke="' + INK + '" stroke-width="2.4" fill="none" stroke-linecap="round"/>' +
        '<circle cx="73" cy="7" r="3.6" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.6"/>';
      underBevel =
        '<rect x="12" y="65" width="76" height="7" fill="' + INK + '" opacity="0.88"/>' +
        '<rect x="12" y="77" width="76" height="7" fill="' + INK + '" opacity="0.88"/>';
      faceExtras = smile(58);
    } else if (arch === 'butterfly') {
      topFeatures =
        '<ellipse cx="14" cy="36" rx="16" ry="20" transform="rotate(-18 14 36)" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="86" cy="36" rx="16" ry="20" transform="rotate(18 86 36)" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="16" cy="66" rx="11" ry="13" transform="rotate(16 16 66)" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="84" cy="66" rx="11" ry="13" transform="rotate(-16 84 66)" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="13" cy="32" r="5" fill="#fde047" opacity="0.92"/><circle cx="87" cy="32" r="5" fill="#fde047" opacity="0.92"/>' +
        '<path d="M40,17 Q34,4 28,6 M60,17 Q66,4 72,6" stroke="' + INK + '" stroke-width="2.2" fill="none" stroke-linecap="round"/>';
      faceExtras = smile(70);
    } else if (arch === 'scarab') {
      topFeatures =
        '<path d="M36,18 Q34,4 43,6 L45,17 Z" fill="#fbbf24" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M64,18 Q66,4 57,6 L55,17 Z" fill="#fbbf24" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<circle cx="50" cy="10" r="6" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="11" cy="52" rx="7" ry="18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="89" cy="52" rx="7" ry="18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<path d="M12,68 Q50,61 88,68" stroke="#fde047" stroke-width="2.2" fill="none"/>' +
        '<line x1="50" y1="64" x2="50" y2="92" stroke="#fde047" stroke-width="2.2"/>';
      faceExtras =
        '<polygon points="43,72 47,78 50,73" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.3" stroke-linejoin="round"/>' +
        '<polygon points="57,72 53,78 50,73" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.3" stroke-linejoin="round"/>';
    } else if (arch === 'crab') {
      topFeatures =
        '<path d="M14,46 Q2,36 5,21 Q12,26 11,17 Q22,23 19,38 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M86,46 Q98,36 95,21 Q88,26 89,17 Q78,23 81,38 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<line x1="36" y1="17" x2="33" y2="8" stroke="' + INK + '" stroke-width="2.4" stroke-linecap="round"/>' +
        '<circle cx="33" cy="8" r="3.6" fill="' + light + '" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<line x1="64" y1="17" x2="67" y2="8" stroke="' + INK + '" stroke-width="2.4" stroke-linecap="round"/>' +
        '<circle cx="67" cy="8" r="3.6" fill="' + light + '" stroke="' + INK + '" stroke-width="1.6"/>';
      underBevel = '<ellipse cx="50" cy="75" rx="24" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="89" cy="14" r="3.5" fill="#bae6fd" opacity="0.85"/><circle cx="10" cy="13" r="2.5" fill="#bae6fd" opacity="0.8"/>' +
        smile(69);
    } else if (arch === 'seahorse') {
      topFeatures =
        '<path d="M32,18 L36,6 L44,13 L50,2 L56,13 L64,6 L68,18 Z" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M13,43 Q1,36 4,50 Q1,61 13,61 Z" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<path d="M87,43 Q99,36 96,50 Q99,61 87,61 Z" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="74" rx="19" ry="13" fill="' + muzzle + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="65" rx="7.5" ry="5" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="65" r="2.2" fill="' + INK + '"/>' +
        '<circle cx="88" cy="22" r="3.5" fill="#bae6fd" opacity="0.85"/><circle cx="93" cy="14" r="2" fill="#bae6fd" opacity="0.75"/>' +
        smile(71);
    } else if (arch === 'octopus') {
      var isSquid = hasTok(sId, 'squid');
      topFeatures =
        (isSquid
          ? '<polygon points="30,18 50,1 70,18" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>'
          : '') +
        '<path d="M16,80 Q4,85 7,95 Q16,98 21,89 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M35,90 Q30,99 40,99 Q46,95 45,90 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<path d="M65,90 Q70,99 60,99 Q54,95 55,90 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<path d="M84,80 Q96,85 93,95 Q84,98 79,89 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel =
        '<circle cx="24" cy="29" r="3.2" fill="' + light + '" opacity="0.58"/><circle cx="76" cy="27" r="2.5" fill="' + light + '" opacity="0.58"/>' +
        '<ellipse cx="50" cy="74" rx="17" ry="10" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="50" cy="69" r="4.8" fill="' + deeper + '" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<circle cx="50" cy="69" r="2.2" fill="#fda4af"/>' +
        '<circle cx="88" cy="22" r="3.5" fill="#bae6fd" opacity="0.85"/>';
    } else if (arch === 'aquatic') {
      topFeatures =
        '<path d="M42,18 Q52,1 62,18 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="13,50 2,36 14,64" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="87,50 98,36 86,64" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="76" rx="25" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<path d="M17,55 Q21,58 17,61 M83,55 Q79,58 83,61" stroke="' + INK + '" stroke-width="1.8" fill="none" stroke-linecap="round" opacity="0.65"/>' +
        mouthPath('M37,70 Q50,78 63,70', '2.4') +
        '<circle cx="88" cy="24" r="4" fill="#bae6fd" opacity="0.85"/><circle cx="93" cy="15" r="2.5" fill="#bae6fd" opacity="0.75"/>';
    } else if (arch === 'penguin') {
      topFeatures =
        (hasTok(sId, 'king') ? crownSvg(-1) : '<path d="M45,17 Q50,7 56,17" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>') +
        '<path d="M13,48 Q2,58 12,74" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,48 Q98,58 88,74" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel =
        '<path d="M16,52 Q16,30 35,34 Q50,39 50,46 Q50,39 65,34 Q84,30 84,52 Q84,86 50,90 Q16,86 16,52 Z" fill="#ffffff"/>';
      faceExtras =
        '<path d="M39,58 Q50,53 61,58 Q59,66 50,68 Q41,66 39,58 Z" fill="#f59e0b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<ellipse cx="50" cy="56.2" rx="5.5" ry="1.8" fill="#fde68a" opacity="0.7"/>' +
        '<path d="M42,60.5 Q50,64 58,60.5" stroke="' + INK + '" stroke-width="1.5" fill="none" stroke-linecap="round"/>';
    } else if (arch === 'owl') {
      topFeatures =
        '<polygon points="13,30 11,8 35,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="87,30 89,8 65,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M13,46 Q2,56 13,70" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,46 Q98,56 87,70" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel =
        '<circle cx="29.5" cy="52" r="15.5" fill="' + light + '" stroke="' + deeper + '" stroke-width="1.4"/>' +
        '<circle cx="70.5" cy="52" r="15.5" fill="' + light + '" stroke="' + deeper + '" stroke-width="1.4"/>' +
        '<ellipse cx="50" cy="79" rx="20" ry="10" fill="' + muzzle + '"/>';
      faceExtras =
        '<path d="M40,74 L43,77 L46,74 M54,74 L57,77 L60,74" stroke="' + dark + '" stroke-width="1.8" fill="none" stroke-linecap="round"/>' +
        '<polygon points="44,57 56,57 50,68" fill="#f59e0b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
    } else if (arch === 'peacock') {
      topFeatures =
        '<circle cx="50" cy="13" r="22" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="23" cy="23" r="15" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="77" cy="23" r="15" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="4" r="4" fill="#1d4ed8" stroke="#fde047" stroke-width="2"/>' +
        '<circle cx="25" cy="15" r="3.8" fill="#1d4ed8" stroke="#fde047" stroke-width="2"/>' +
        '<circle cx="75" cy="15" r="3.8" fill="#1d4ed8" stroke="#fde047" stroke-width="2"/>' +
        '<path d="M45,18 L43,8 M50,17 L50,6 M55,18 L57,8" stroke="#fde047" stroke-width="2" stroke-linecap="round"/>';
      underBevel = '<ellipse cx="50" cy="79" rx="18" ry="9.5" fill="' + muzzle + '"/>';
      faceExtras = '<polygon points="43,57 57,57 50,69" fill="#f59e0b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
    } else if (arch === 'phoenix') {
      topFeatures =
        '<path d="M36,18 Q38,2 46,11 Q50,1 55,11 Q62,2 64,18 Z" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M13,40 Q1,44 5,58 Q1,68 13,72 Z" fill="#fb923c" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,40 Q99,44 95,58 Q99,68 87,72 Z" fill="#fb923c" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="79" rx="19" ry="9.5" fill="#fef08a"/>';
      faceExtras = '<polygon points="42,56 58,56 50,70" fill="#f59e0b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      brow = '<path d="M21,36 L39,40" stroke="' + INK + '" stroke-width="2.6" stroke-linecap="round"/><path d="M79,36 L61,40" stroke="' + INK + '" stroke-width="2.6" stroke-linecap="round"/>';
    } else if (arch === 'kiwi') {
      topFeatures =
        '<path d="M44,18 Q48,7 52,14 Q56,7 58,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<ellipse cx="12" cy="57" rx="5" ry="10" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="88" cy="57" rx="5" ry="10" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="79" rx="18" ry="9.5" fill="' + muzzle + '"/>';
      faceExtras = '<path d="M45,55 L55,55 L51.5,82 Q50,85 48.5,82 Z" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
    } else if (arch === 'bird') {
      var isDuck = hasTok(sId, 'duck|chick');
      var isBirdPirate = hasTok(sId, 'pirate');
      topFeatures =
        (isDuck
          ? '<path d="M43,17 Q46,4 52,10 Q56,4 58,17 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>'
          : '<path d="M40,18 Q46,2 53,10 Q59,4 60,18 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>') +
        '<path d="M13,47 Q2,54 7,66 Q10,70 13,66 Z" fill="' + (isDuck ? light : dark) + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,47 Q98,54 93,66 Q90,70 87,66 Z" fill="' + (isDuck ? light : dark) + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel =
        '<ellipse cx="50" cy="77" rx="21" ry="10.5" fill="' + muzzle + '" opacity="0.88"/>' +
        (isBirdPirate ? '<path d="M12,27 Q50,21 88,27 L88,34 Q50,29 12,34 Z" fill="#dc2626"/>' : '');
      faceExtras =
        (isDuck
          ? '<path d="M37.5,57.5 Q37.5,50 50,50 Q62.5,50 62.5,57.5 Q62.5,66.5 50,67.5 Q37.5,66.5 37.5,57.5 Z" fill="#f97316" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
            '<path d="M39,58.8 Q50,63.5 61,58.8 Q59,65.5 50,66.5 Q41,65.5 39,58.8 Z" fill="#ea580c"/>' +
            '<ellipse cx="50" cy="54" rx="7.2" ry="2.4" fill="#fdba74" opacity="0.85"/>' +
            '<path d="M40.5,59 Q50,63 59.5,59" stroke="' + INK + '" stroke-width="1.5" fill="none" stroke-linecap="round" opacity="0.55"/>'
          : '<path d="M41,54 Q50,50 59,54 L50,69 Z" fill="#f59e0b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
            '<ellipse cx="50" cy="54.5" rx="4.5" ry="1.6" fill="#fde68a" opacity="0.8"/>') +
        (isBirdPirate
          ? '<path d="M16,36 L43,53" stroke="' + INK + '" stroke-width="2.4"/><circle cx="29.5" cy="53" r="13.5" fill="' + INK + '"/>'
          : '');
    } else if (arch === 'bat') {
      topFeatures =
        '<polygon points="16,28 21,4 39,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="20,24 23,10 34,18" fill="#f472b6"/>' +
        '<polygon points="84,28 79,4 61,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="80,24 77,10 66,18" fill="#f472b6"/>' +
        '<path d="M13,44 Q1,36 2,54 Q7,56 7,65 Q11,64 13,72 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,44 Q99,36 98,54 Q93,56 93,65 Q89,64 87,72 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="71" rx="18" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="46,62 54,62 50,67" fill="#fb7185" stroke="' + INK + '" stroke-width="1.4" stroke-linejoin="round"/>' +
        smile(71) +
        '<polygon points="42,72 44,78 46,72" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>' +
        '<polygon points="54,72 56,78 58,72" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>';
    } else if (arch === 'bunny') {
      topFeatures =
        '<ellipse cx="31" cy="13" rx="9" ry="18" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="31" cy="14" rx="4.5" ry="11" fill="#fda4af"/>' +
        '<ellipse cx="69" cy="13" rx="9" ry="18" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="69" cy="14" rx="4.5" ry="11" fill="#fda4af"/>';
      underBevel = '<ellipse cx="50" cy="71" rx="18" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="46,62 54,62 50,67" fill="#fb7185" stroke="' + INK + '" stroke-width="1.5" stroke-linejoin="round"/>' +
        wMouth(70) +
        '<rect x="46" y="72" width="4" height="5" rx="1" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>' +
        '<rect x="50" y="72" width="4" height="5" rx="1" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>';
    } else if (arch === 'hamster') {
      topFeatures =
        '<circle cx="21" cy="20" r="10" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="21" cy="20" r="5" fill="#fda4af"/>' +
        '<circle cx="79" cy="20" r="10" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="79" cy="20" r="5" fill="#fda4af"/>';
      underBevel =
        '<ellipse cx="32" cy="70" rx="14" ry="11" fill="' + muzzle + '"/>' +
        '<ellipse cx="68" cy="70" rx="14" ry="11" fill="' + muzzle + '"/>' +
        '<ellipse cx="50" cy="71" rx="14" ry="10" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="47,63 53,63 50,67" fill="#fb7185" stroke="' + INK + '" stroke-width="1.3" stroke-linejoin="round"/>' +
        wMouth(70) +
        '<rect x="48" y="73" width="4" height="4" rx="1" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>';
    } else if (arch === 'squirrel') {
      topFeatures =
        '<path d="M86,78 Q104,64 97,36 Q93,22 83,28 Q89,42 86,62 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="18,27 23,5 38,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="82,27 77,5 62,18" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="22,24 25,11 34,18" fill="#fda4af"/>' +
        '<polygon points="78,24 75,11 66,18" fill="#fda4af"/>';
      underBevel = '<ellipse cx="50" cy="71" rx="20" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="46,63 54,63 50,68" fill="' + INK + '"/>' +
        wMouth(71) +
        '<rect x="48" y="73.5" width="4" height="4" rx="1" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>';
    } else if (arch === 'capybara') {
      topFeatures =
        '<ellipse cx="22" cy="20" rx="9" ry="7" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="78" cy="20" rx="9" ry="7" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="13" r="6" fill="#fb923c" stroke="' + INK + '" stroke-width="1.8"/>' +
        '<ellipse cx="52" cy="7" rx="3" ry="1.6" fill="#22c55e" stroke="' + INK + '" stroke-width="1.1"/>';
      underBevel = '<ellipse cx="50" cy="69" rx="22" ry="14" fill="' + light + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="63" rx="9" ry="5" fill="' + deeper + '" stroke="' + INK + '" stroke-width="1.6"/>' +
        smile(71);
    } else if (arch === 'koala') {
      topFeatures =
        '<circle cx="13" cy="36" r="14" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="13" cy="36" r="8" fill="#f1f5f9"/>' +
        '<circle cx="87" cy="36" r="14" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="87" cy="36" r="8" fill="#f1f5f9"/>';
      underBevel = '<ellipse cx="50" cy="72" rx="18" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="59" rx="6.5" ry="10.2" fill="' + INK + '"/>' +
        '<ellipse cx="48.5" cy="55" rx="2" ry="3" fill="#ffffff" opacity="0.35"/>' +
        smile(73);
    } else if (arch === 'otter') {
      topFeatures =
        '<circle cx="20" cy="21" r="9" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="20" cy="21" r="4.5" fill="' + muzzle + '"/>' +
        '<circle cx="80" cy="21" r="9" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="80" cy="21" r="4.5" fill="' + muzzle + '"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="22" ry="13" fill="' + muzzle + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="64" rx="6.5" ry="4.5" fill="' + INK + '"/>' +
        wMouth(71) +
        '<line x1="15" y1="64" x2="27" y2="66" stroke="' + INK + '" stroke-width="1.6" stroke-linecap="round"/>' +
        '<line x1="15" y1="71" x2="27" y2="71" stroke="' + INK + '" stroke-width="1.6" stroke-linecap="round"/>' +
        '<line x1="85" y1="64" x2="73" y2="66" stroke="' + INK + '" stroke-width="1.6" stroke-linecap="round"/>' +
        '<line x1="85" y1="71" x2="73" y2="71" stroke="' + INK + '" stroke-width="1.6" stroke-linecap="round"/>';
    } else if (arch === 'axolotl') {
      topFeatures =
        '<path d="M14,32 L3,22 M13,43 L2,40 M14,54 L3,58" stroke="' + INK + '" stroke-width="6.5" stroke-linecap="round"/>' +
        '<path d="M86,32 L97,22 M87,43 L98,40 M86,54 L97,58" stroke="' + INK + '" stroke-width="6.5" stroke-linecap="round"/>' +
        '<path d="M14,32 L3,22 M13,43 L2,40 M14,54 L3,58" stroke="#f43f5e" stroke-width="4.2" stroke-linecap="round"/>' +
        '<path d="M86,32 L97,22 M87,43 L98,40 M86,54 L97,58" stroke="#f43f5e" stroke-width="4.2" stroke-linecap="round"/>' +
        '<path d="M14,32 L3,22 M13,43 L2,40 M14,54 L3,58" stroke="#fda4af" stroke-width="1.8" stroke-linecap="round"/>' +
        '<path d="M86,32 L97,22 M87,43 L98,40 M86,54 L97,58" stroke="#fda4af" stroke-width="1.8" stroke-linecap="round"/>';
      underBevel = '<ellipse cx="50" cy="72" rx="22" ry="11" fill="' + muzzle + '"/>';
      faceExtras = mouthPath('M36,68 Q50,78 64,68', '2.4');
    } else if (arch === 'red_panda') {
      topFeatures =
        '<polygon points="13,30 18,5 39,19" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="18,26 21,11 34,19" fill="#ffffff"/>' +
        '<polygon points="87,30 82,5 61,19" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="82,26 79,11 66,19" fill="#ffffff"/>';
      underBevel =
        '<path d="M23,62 L31,68 L25,75" stroke="' + deeper + '" stroke-width="5" fill="none" stroke-linecap="round"/>' +
        '<path d="M77,62 L69,68 L75,75" stroke="' + deeper + '" stroke-width="5" fill="none" stroke-linecap="round"/>' +
        '<ellipse cx="50" cy="70" rx="18" ry="11" fill="#ffffff"/>';
      faceExtras =
        '<ellipse cx="50" cy="65" rx="5.5" ry="4" fill="' + INK + '"/>' +
        smile(71);
      brow = '<ellipse cx="29.5" cy="34" rx="5.5" ry="2.5" fill="#ffffff"/><ellipse cx="70.5" cy="34" rx="5.5" ry="2.5" fill="#ffffff"/>';
    } else if (arch === 'badger') {
      topFeatures =
        '<circle cx="20" cy="20" r="10" fill="#1e293b" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="20" cy="20" r="4.5" fill="#ffffff"/>' +
        '<circle cx="80" cy="20" r="10" fill="#1e293b" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="80" cy="20" r="4.5" fill="#ffffff"/>';
      underBevel =
        '<path d="M41,16 L59,16 L56,74 L44,74 Z" fill="#ffffff" opacity="0.92"/>' +
        '<ellipse cx="29.5" cy="52" rx="14" ry="13.5" fill="#1e293b"/>' +
        '<ellipse cx="70.5" cy="52" rx="14" ry="13.5" fill="#1e293b"/>';
      faceExtras =
        '<ellipse cx="50" cy="66" rx="6.5" ry="4.5" fill="' + INK + '"/>' +
        smile(73);
    } else if (arch === 'raccoon') {
      topFeatures =
        '<polygon points="14,30 20,5 39,19" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="19,25 23,11 34,19" fill="#f1f5f9"/>' +
        '<polygon points="86,30 80,5 61,19" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="81,25 77,11 66,19" fill="#f1f5f9"/>' +
        (hasTok(sId, 'cyber') ? '<line x1="50" y1="5" x2="50" y2="17" stroke="' + INK + '" stroke-width="4.5" stroke-linecap="round"/><line x1="50" y1="5" x2="50" y2="17" stroke="#38bdf8" stroke-width="2.4" stroke-linecap="round"/><circle cx="50" cy="5" r="4.5" fill="#22d3ee" stroke="' + INK + '" stroke-width="1.8"/>' : '');
      underBevel =
        '<rect x="15" y="38" width="70" height="27" rx="13" fill="#1e293b"/>' +
        '<ellipse cx="50" cy="71" rx="18" ry="11" fill="#f8fafc"/>';
      faceExtras =
        '<ellipse cx="50" cy="65" rx="6" ry="4.2" fill="' + INK + '"/>' +
        smile(71);
    } else if (arch === 'panda') {
      topFeatures =
        '<circle cx="20" cy="19" r="12" fill="#1e293b" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="80" cy="19" r="12" fill="#1e293b" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<ellipse cx="29.5" cy="52" rx="14.5" ry="15.5" transform="rotate(-12 29.5 52)" fill="#1e293b"/>' +
        '<ellipse cx="70.5" cy="52" rx="14.5" ry="15.5" transform="rotate(12 70.5 52)" fill="#1e293b"/>' +
        '<ellipse cx="50" cy="69" rx="18" ry="11" fill="#ffffff"/>';
      faceExtras =
        '<ellipse cx="50" cy="64" rx="6" ry="4" fill="' + INK + '"/>' +
        smile(71);
    } else if (arch === 'monkey') {
      topFeatures =
        '<circle cx="10" cy="48" r="11" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="10" cy="48" r="6" fill="#fed7aa"/>' +
        '<circle cx="90" cy="48" r="11" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="90" cy="48" r="6" fill="#fed7aa"/>' +
        '<path d="M46,17 Q50,5 57,12 Q53,15 55,17" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linecap="round"/>';
      underBevel =
        '<path d="M16,46 Q16,30 35,34 Q50,38 50,44 Q50,38 65,34 Q84,30 84,46 Q84,86 50,89 Q16,86 16,46 Z" fill="#fed7aa"/>';
      faceExtras =
        '<circle cx="46" cy="63" r="1.8" fill="#7c2d12"/><circle cx="54" cy="63" r="1.8" fill="#7c2d12"/>' +
        mouthPath('M39,69 Q50,77 61,69', '2.4');
    } else if (arch === 'elephant') {
      var isMammoth = hasTok(sId, 'mammoth');
      topFeatures =
        '<ellipse cx="10" cy="52" rx="13" ry="22" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="90" cy="52" rx="13" ry="22" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        (isMammoth ? '<path d="M40,17 Q48,5 58,11 Q55,15 61,17 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' : '');
      faceExtras =
        (isMammoth
          ? '<path d="M32,68 Q22,82 36,88 Q32,78 39,71 Z" fill="#fef3c7" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
            '<path d="M68,68 Q78,82 64,88 Q68,78 61,71 Z" fill="#fef3c7" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>'
          : '') +
        '<path d="M46,58 Q46,81 59,79 Q65,78 63,72" stroke="' + INK + '" stroke-width="9.5" fill="none" stroke-linecap="round"/>' +
        '<path d="M46,58 Q46,81 59,79 Q65,78 63,72" stroke="' + base + '" stroke-width="5.8" fill="none" stroke-linecap="round"/>';
    } else if (arch === 'unicorn') {
      topFeatures =
        '<ellipse cx="28" cy="14" rx="7" ry="13" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="28" cy="15" rx="3.2" ry="7.5" fill="#fda4af"/>' +
        '<ellipse cx="72" cy="14" rx="7" ry="13" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="72" cy="15" rx="3.2" ry="7.5" fill="#fda4af"/>' +
        '<polygon points="44,17 50,1 56,17" fill="#fde047" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<line x1="46" y1="12" x2="53" y2="9" stroke="#ca8a04" stroke-width="1.3"/>' +
        '<line x1="47" y1="7" x2="52" y2="5" stroke="#ca8a04" stroke-width="1.3"/>';
      underBevel =
        '<path d="M36,16 Q46,26 42,33 Q53,26 57,32 Q64,24 60,16 Z" fill="#f472b6"/>' +
        '<ellipse cx="50" cy="69" rx="21" ry="12.5" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="44" cy="65" r="2.3" fill="#f43f5e"/><circle cx="56" cy="65" r="2.3" fill="#f43f5e"/>' +
        smile(71);
    } else if (arch === 'pegasus') {
      topFeatures =
        '<ellipse cx="28" cy="14" rx="7" ry="13" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="28" cy="15" rx="3.2" ry="7.5" fill="#fda4af"/>' +
        '<ellipse cx="72" cy="14" rx="7" ry="13" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="72" cy="15" rx="3.2" ry="7.5" fill="#fda4af"/>' +
        '<path d="M13,40 Q1,34 4,50 Q1,60 13,66 Z" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,40 Q99,34 96,50 Q99,60 87,66 Z" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel =
        '<path d="M37,16 Q48,27 45,34 Q55,27 60,32 Q64,23 58,16 Z" fill="#fde047"/>' +
        '<ellipse cx="50" cy="69" rx="21" ry="12.5" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="44" cy="65" r="2.2" fill="' + INK + '"/><circle cx="56" cy="65" r="2.2" fill="' + INK + '"/>' +
        smile(71);
    } else if (arch === 'deer') {
      topFeatures =
        '<path d="M31,18 L23,4 M27,12 L17,11 M25,8 L30,2" stroke="' + INK + '" stroke-width="3.2" fill="none" stroke-linecap="round"/>' +
        '<path d="M31,18 L23,4 M27,12 L17,11 M25,8 L30,2" stroke="#92400e" stroke-width="1.7" fill="none" stroke-linecap="round"/>' +
        '<path d="M69,18 L77,4 M73,12 L83,11 M75,8 L70,2" stroke="' + INK + '" stroke-width="3.2" fill="none" stroke-linecap="round"/>' +
        '<path d="M69,18 L77,4 M73,12 L83,11 M75,8 L70,2" stroke="#92400e" stroke-width="1.7" fill="none" stroke-linecap="round"/>' +
        '<ellipse cx="15" cy="27" rx="9" ry="5" transform="rotate(-25 15 27)" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="85" cy="27" rx="9" ry="5" transform="rotate(25 85 27)" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="19" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="64" rx="6" ry="4.2" fill="' + INK + '"/>' +
        smile(71);
    } else if (arch === 'sheep') {
      topFeatures =
        '<circle cx="34" cy="16" r="10" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="50" cy="13" r="11" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="66" cy="16" r="10" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="12" cy="36" rx="9" ry="5.5" transform="rotate(-25 12 36)" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="88" cy="36" rx="9" ry="5.5" transform="rotate(25 88 36)" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel =
        '<circle cx="36" cy="22" r="8" fill="#f8fafc"/><circle cx="50" cy="20" r="9" fill="#f8fafc"/><circle cx="64" cy="22" r="8" fill="#f8fafc"/>' +
        '<ellipse cx="50" cy="70" rx="18" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="47,64 53,64 50,68" fill="#fb7185" stroke="' + INK + '" stroke-width="1.3" stroke-linejoin="round"/>' +
        wMouth(70);
    } else if (arch === 'ram') {
      topFeatures =
        '<path d="M30,20 Q10,5 4,21 Q2,35 16,34 Q12,25 19,20" stroke="' + INK + '" stroke-width="8.8" fill="none" stroke-linecap="round"/>' +
        '<path d="M30,20 Q10,5 4,21 Q2,35 16,34 Q12,25 19,20" stroke="#fde047" stroke-width="5.0" fill="none" stroke-linecap="round"/>' +
        '<path d="M70,20 Q90,5 96,21 Q98,35 84,34 Q88,25 81,20" stroke="' + INK + '" stroke-width="8.8" fill="none" stroke-linecap="round"/>' +
        '<path d="M70,20 Q90,5 96,21 Q98,35 84,34 Q88,25 81,20" stroke="#fde047" stroke-width="5.0" fill="none" stroke-linecap="round"/>' +
        '<circle cx="42" cy="16" r="7" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="58" cy="16" r="7" fill="#f8fafc" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="19" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="45" cy="65" r="2.2" fill="' + INK + '"/><circle cx="55" cy="65" r="2.2" fill="' + INK + '"/>' +
        wMouth(70);
      brow = '<path d="M22,36.5 L39,39.5" stroke="' + INK + '" stroke-width="2.5" stroke-linecap="round"/><path d="M78,36.5 L61,39.5" stroke="' + INK + '" stroke-width="2.5" stroke-linecap="round"/>';
    } else if (arch === 'bull') {
      topFeatures =
        '<path d="M24,22 Q6,14 7,2 Q17,10 33,17 Z" fill="#fef3c7" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M76,22 Q94,14 93,2 Q83,10 67,17 Z" fill="#fef3c7" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<ellipse cx="12" cy="34" rx="7" ry="4.5" transform="rotate(-20 12 34)" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<ellipse cx="88" cy="34" rx="7" ry="4.5" transform="rotate(20 88 34)" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="22" ry="13" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="42" cy="65.5" r="2.4" fill="' + INK + '"/><circle cx="58" cy="65.5" r="2.4" fill="' + INK + '"/>' +
        '<circle cx="50" cy="73.5" r="5.5" fill="none" stroke="' + INK + '" stroke-width="4.2"/>' +
        '<circle cx="50" cy="73.5" r="5.5" fill="none" stroke="#fbbf24" stroke-width="2.4"/>';
      brow = '<path d="M21,36 L39,40" stroke="' + INK + '" stroke-width="2.7" stroke-linecap="round"/><path d="M79,36 L61,40" stroke="' + INK + '" stroke-width="2.7" stroke-linecap="round"/>';
    } else if (arch === 'griffin') {
      topFeatures =
        '<polygon points="14,31 13,6 37,18" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<polygon points="86,31 87,6 63,18" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M13,43 Q2,48 5,62 Q9,67 13,72 Z" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<path d="M87,43 Q98,48 95,62 Q91,67 87,72 Z" fill="' + light + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="77" rx="19" ry="10" fill="' + muzzle + '"/>';
      faceExtras = '<polygon points="42,56 58,56 50,70" fill="#f59e0b" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>';
      brow = '<path d="M21,36 L39,40" stroke="' + INK + '" stroke-width="2.6" stroke-linecap="round"/><path d="M79,36 L61,40" stroke="' + INK + '" stroke-width="2.6" stroke-linecap="round"/>';
    } else if (arch === 'lion') {
      topFeatures =
        '<polygon points="50,2 59,12 72,6 74,20 88,19 84,33 96,42 87,54 95,67 83,74 86,86 72,85 63,94 50,87 37,94 28,85 14,86 17,74 5,67 13,54 4,42 16,33 12,19 26,20 28,6 41,12" fill="' + dark + '" stroke="' + INK + '" stroke-width="' + INK_W + '" stroke-linejoin="round"/>' +
        '<circle cx="23" cy="21" r="9" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>' +
        '<circle cx="77" cy="21" r="9" fill="' + base + '" stroke="' + INK + '" stroke-width="' + INK_W + '"/>';
      underBevel = '<ellipse cx="50" cy="69" rx="18" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="44,62 56,62 50,68" fill="' + INK + '"/>' +
        smile(71);
      brow = '<ellipse cx="29.5" cy="34.5" rx="5.5" ry="2.4" fill="' + deeper + '"/><ellipse cx="70.5" cy="34.5" rx="5.5" ry="2.4" fill="' + deeper + '"/>';
    } else if (arch === 'feline') {
      topFeatures =
        '<polygon points="15,32 18,6 41,22" fill="' + base + '" stroke="' + INK + '" stroke-width="2.6" stroke-linejoin="round"/>' +
        '<polygon points="20,27 21,13 35,22" fill="#fda4af"/>' +
        '<polygon points="85,32 82,6 59,22" fill="' + base + '" stroke="' + INK + '" stroke-width="2.6" stroke-linejoin="round"/>' +
        '<polygon points="80,27 79,13 65,22" fill="#fda4af"/>';
      underBevel =
        (hasTok(sId, 'samurai')
          ? '<rect x="14" y="25" width="72" height="7" fill="#dc2626"/>'
          : '<path d="M45,20 L47,30 M50,19 L50,32 M55,20 L53,30" stroke="' + dark + '" stroke-width="2.6" stroke-linecap="round"/>') +
        '<ellipse cx="50" cy="69" rx="17.5" ry="11.5" fill="' + muzzle + '"/>';
      faceExtras =
        (hasTok(sId, 'samurai') ? '<polygon points="44,25 50,14 56,25" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.5" stroke-linejoin="round"/>' : '') +
        '<polygon points="45,62 55,62 50,67.5" fill="#fb7185" stroke="' + INK + '" stroke-width="1.6" stroke-linejoin="round"/>' +
        wMouth(70) +
        '<line x1="15" y1="60" x2="29" y2="63" stroke="' + INK + '" stroke-width="2.1" stroke-linecap="round"/>' +
        '<line x1="15" y1="68" x2="29" y2="68" stroke="' + INK + '" stroke-width="2.1" stroke-linecap="round"/>' +
        '<line x1="85" y1="60" x2="71" y2="63" stroke="' + INK + '" stroke-width="2.1" stroke-linecap="round"/>' +
        '<line x1="85" y1="68" x2="71" y2="68" stroke="' + INK + '" stroke-width="2.1" stroke-linecap="round"/>';
    } else if (arch === 'fox') {
      topFeatures =
        '<polygon points="15,32 19,3 42,22" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<polygon points="20,27 22,10 36,22" fill="' + muzzle + '"/>' +
        '<polygon points="85,32 81,3 58,22" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<polygon points="80,27 78,10 64,22" fill="' + muzzle + '"/>' +
        '<path d="M16,66 L8,62 L14,72 L9,75 L16,78 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M84,66 L92,62 L86,72 L91,75 L84,78 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>';
      underBevel = '<path d="M14,60 Q32,53 50,57 Q68,53 86,60 L86,90 L14,90 Z" fill="' + muzzle + '"/>';
      faceExtras =
        '<polygon points="45,62 55,62 50,68" fill="' + INK + '"/>' +
        smile(71);
    } else if (arch === 'wolf') {
      topFeatures =
        '<polygon points="15,32 18,3 42,22" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<polygon points="20,27 22,11 36,22" fill="' + light + '"/>' +
        '<polygon points="85,32 82,3 58,22" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<polygon points="80,27 78,11 64,22" fill="' + light + '"/>' +
        '<polygon points="42,19 50,9 58,19" fill="' + base + '" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>';
      underBevel = '<path d="M14,61 Q32,54 50,56 Q68,54 86,61 L86,90 L14,90 Z" fill="' + muzzle + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="64" rx="8" ry="5" fill="' + INK + '"/>' +
        mouthPath('M40,72 Q50,77 60,72', '2.6') +
        (_suppressDefaultMouth ? '' : (
          '<polygon points="41,72 43,77 45,72" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>' +
          '<polygon points="55,72 57,77 59,72" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>'
        ));
      brow = '<path d="M24,37 L41,41" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/><path d="M76,37 L59,41" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>';
    } else if (arch === 'canine') {
      topFeatures =
        '<polygon points="16,32 22,4 43,23" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<polygon points="21,28 24,11 37,23" fill="' + light + '"/>' +
        '<polygon points="84,32 78,4 57,23" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<polygon points="79,28 76,11 63,23" fill="' + light + '"/>' +
        '<polygon points="42,19 50,9 58,19" fill="' + base + '" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>' +
        '<path d="M16,66 L9,62 L15,72 L10,74 L17,78 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M84,66 L91,62 L85,72 L90,74 L83,78 Z" fill="' + base + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>';
      underBevel =
        (hasTok(sId, 'samurai') ? '<rect x="14" y="25" width="72" height="6.5" fill="#dc2626"/>' : '') +
        '<path d="M14,60 Q28,53 50,55 Q72,53 86,60 L86,90 L14,90 Z" fill="' + muzzle + '"/>';
      faceExtras =
        '<ellipse cx="50" cy="63" rx="8.5" ry="5.5" fill="' + INK + '"/>' +
        '<ellipse cx="48" cy="61.5" rx="2.5" ry="1.2" fill="#ffffff" opacity="0.55"/>' +
        mouthPath('M43,71.5 Q50,77 57,71.5', '2.8') +
        '<rect x="36" y="83" width="28" height="5.5" rx="2.7" fill="#ef4444" stroke="' + INK + '" stroke-width="1.6"/>' +
        '<circle cx="50" cy="86.5" r="3.4" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.5"/>';
      brow = '<ellipse cx="32" cy="36.5" rx="5.5" ry="2.5" fill="' + dark + '"/><ellipse cx="68" cy="36.5" rx="5.5" ry="2.5" fill="' + dark + '"/>';
    } else if (arch === 'dino') {
      topFeatures =
        '<polygon points="27,20 33,8 39,20" fill="' + light + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<polygon points="44,19 50,5 56,19" fill="' + light + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<polygon points="61,20 67,8 73,20" fill="' + light + '" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<polygon points="15,44 6,50 15,57" fill="' + light + '" stroke="' + INK + '" stroke-width="2.1" stroke-linejoin="round"/>' +
        '<polygon points="85,44 94,50 85,57" fill="' + light + '" stroke="' + INK + '" stroke-width="2.1" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="69" rx="22" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="42" cy="64" r="2.2" fill="' + INK + '" opacity="0.75"/><circle cx="58" cy="64" r="2.2" fill="' + INK + '" opacity="0.75"/>' +
        (_suppressDefaultMouth ? '' : '<path d="M35,70 L40,75.5 L45,70 L50,75.5 L55,70 L60,75.5 L65,70" fill="#ffffff" stroke="' + INK + '" stroke-width="1.7" stroke-linejoin="round"/>');
      brow = '<path d="M24,37.5 L41,41.5" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/><path d="M76,37.5 L59,41.5" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>';
    } else if (arch === 'cobra') {
      topFeatures =
        '<path d="M16,32 Q3,30 3,52 Q3,76 18,78 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>' +
        '<path d="M84,32 Q97,30 97,52 Q97,76 82,78 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>' +
        '<path d="M14,40 Q7,42 7,54 Q7,66 15,69" stroke="' + light + '" stroke-width="2.5" fill="none" stroke-linecap="round"/>' +
        '<path d="M86,40 Q93,42 93,54 Q93,66 85,69" stroke="' + light + '" stroke-width="2.5" fill="none" stroke-linecap="round"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="20" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="44" cy="65" r="2.2" fill="' + INK + '"/><circle cx="56" cy="65" r="2.2" fill="' + INK + '"/>' +
        mouthPath('M40,70 Q50,74 60,70', '2.5') +
        '<path d="M50,72.5 L50,83 L46,87 M50,83 L54,87" stroke="#f43f5e" stroke-width="2.3" fill="none" stroke-linecap="round"/>';
      brow = '<path d="M24,37 L41,41.5" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/><path d="M76,37 L59,41.5" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>';
    } else if (arch === 'reptile') {
      topFeatures =
        '<path d="M84,78 Q101,72 97,55 Q93,48 89,54 Q93,60 85,68 Z" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.3" stroke-linejoin="round"/>' +
        '<polygon points="34,20 38,9 43,19" fill="' + light + '" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>' +
        '<polygon points="46,19 50,7 54,19" fill="' + light + '" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>' +
        '<polygon points="57,19 62,9 66,20" fill="' + light + '" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="72" rx="22" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="43" cy="66" r="2" fill="' + INK + '" opacity="0.7"/><circle cx="57" cy="66" r="2" fill="' + INK + '" opacity="0.7"/>' +
        mouthPath('M37,71 Q50,77.5 63,71', '2.6');
    } else if (arch === 'oni') {
      topFeatures =
        '<path d="M26,21 Q20,6 26,2 Q32,8 37,19 Z" fill="#fef3c7" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M74,21 Q80,6 74,2 Q68,8 63,19 Z" fill="#fef3c7" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="72" rx="22" ry="12" fill="' + light + '"/>';
      faceExtras =
        mouthPath('M36,74.5 Q50,69.5 64,74.5', '2.7') +
        (_suppressDefaultMouth ? '' : (
          '<polygon points="38,73.5 41,65 44,73.5" fill="#ffffff" stroke="' + INK + '" stroke-width="1.5" stroke-linejoin="round"/>' +
          '<polygon points="56,73.5 59,65 62,73.5" fill="#ffffff" stroke="' + INK + '" stroke-width="1.5" stroke-linejoin="round"/>'
        ));
      brow = '<path d="M23,36 L41,41.5" stroke="' + INK + '" stroke-width="3.4" stroke-linecap="round"/><path d="M77,36 L59,41.5" stroke="' + INK + '" stroke-width="3.4" stroke-linecap="round"/>';
    } else if (arch === 'dragon') {
      topFeatures =
        '<path d="M24,24 Q14,10 12,3 Q25,8 37,19 Z" fill="#fbbf24" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M76,24 Q86,10 88,3 Q75,8 63,19 Z" fill="#fbbf24" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        (hasTok(sId, 'cyber')
          ? '<line x1="50" y1="4" x2="50" y2="18" stroke="' + INK + '" stroke-width="5" stroke-linecap="round"/><line x1="50" y1="4" x2="50" y2="18" stroke="#38bdf8" stroke-width="2.6" stroke-linecap="round"/><circle cx="50" cy="4" r="4.5" fill="#22d3ee" stroke="' + INK + '" stroke-width="2"/>'
          : '<polygon points="43,19 50,6 57,19" fill="#f59e0b" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>');
      underBevel =
        '<path d="M26,74 Q50,63 74,74 L74,90 L26,90 Z" fill="' + light + '"/>' +
        '<line x1="34" y1="81" x2="66" y2="81" stroke="' + base + '" stroke-width="2" opacity="0.55"/>' +
        '<ellipse cx="50" cy="66" rx="22" ry="11" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="41" cy="64" r="2.7" fill="' + INK + '"/><circle cx="59" cy="64" r="2.7" fill="' + INK + '"/>' +
        (_suppressDefaultMouth ? '' : '<path d="M36,71.5 L40,75.5 L44,71.5 M56,71.5 L60,75.5 L64,71.5" fill="#ffffff" stroke="' + INK + '" stroke-width="1.6" stroke-linejoin="round"/>');
      brow = '<path d="M24,37.5 L41,41.5" stroke="' + INK + '" stroke-width="3.2" stroke-linecap="round"/><path d="M76,37.5 L59,41.5" stroke="' + INK + '" stroke-width="3.2" stroke-linecap="round"/>';
    } else if (arch === 'yeti') {
      topFeatures =
        '<path d="M24,22 Q16,10 15,3 Q26,8 35,19 Z" fill="#bae6fd" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M76,22 Q84,10 85,3 Q74,8 65,19 Z" fill="#bae6fd" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M32,20 L40,8 L50,15 L60,8 L68,20 Z" fill="#f0f9ff" stroke="' + INK + '" stroke-width="2.1" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="21" ry="13" fill="#e0f2fe"/>';
      faceExtras =
        mouthPath('M37,69 Q50,78 63,69', '2.7') +
        (_suppressDefaultMouth ? '' : '<polygon points="41,72 43,66 45,72" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/><polygon points="55,72 57,66 59,72" fill="#ffffff" stroke="' + INK + '" stroke-width="1.2"/>');
      brow = '<ellipse cx="32" cy="36.5" rx="7" ry="3" fill="#ffffff" stroke="' + INK + '" stroke-width="1.5"/><ellipse cx="68" cy="36.5" rx="7" ry="3" fill="#ffffff" stroke="' + INK + '" stroke-width="1.5"/>';
    } else if (arch === 'sphinx') {
      topFeatures =
        '<path d="M10,56 Q8,15 50,11 Q92,15 90,56 L84,84 L74,84 L74,24 L26,24 L26,84 L16,84 Z" fill="#1e293b" stroke="#fbbf24" stroke-width="2.3"/>' +
        '<polygon points="46,18 50,5 54,18" fill="#fbbf24" stroke="' + INK + '" stroke-width="1.8" stroke-linejoin="round"/>';
      underBevel =
        '<line x1="14" y1="36" x2="25" y2="36" stroke="#fbbf24" stroke-width="2.5"/>' +
        '<line x1="14" y1="48" x2="25" y2="48" stroke="#fbbf24" stroke-width="2.5"/>' +
        '<line x1="75" y1="36" x2="86" y2="36" stroke="#fbbf24" stroke-width="2.5"/>' +
        '<line x1="75" y1="48" x2="86" y2="48" stroke="#fbbf24" stroke-width="2.5"/>' +
        '<ellipse cx="50" cy="70" rx="18" ry="11" fill="' + muzzle + '"/>';
      faceExtras = smile(71);
      brow = '<path d="M25,37.5 L42,40" stroke="#fbbf24" stroke-width="2.5" stroke-linecap="round"/><path d="M75,37.5 L58,40" stroke="#fbbf24" stroke-width="2.5" stroke-linecap="round"/>';
    } else if (arch === 'ninja') {
      topFeatures =
        '<path d="M84,26 L98,19 L95,28 Z" fill="#dc2626" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>' +
        '<path d="M84,30 L98,35 L92,40 Z" fill="#dc2626" stroke="' + INK + '" stroke-width="2" stroke-linejoin="round"/>';
      underBevel =
        '<rect x="14" y="25" width="72" height="9" fill="#dc2626"/>' +
        '<path d="M14,60 Q50,56 86,60 L86,90 L14,90 Z" fill="#1e293b"/>' +
        '<line x1="36" y1="73" x2="64" y2="73" stroke="#334155" stroke-width="2" stroke-linecap="round"/>';
      faceExtras =
        '<rect x="38" y="24" width="24" height="11" rx="3" fill="#cbd5e1" stroke="' + INK + '" stroke-width="1.8"/>';
      brow = '<path d="M24,38 L41,41" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/><path d="M76,38 L59,41" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>';
    } else if (arch === 'knight') {
      topFeatures =
        '<path d="M40,19 Q44,2 56,5 Q63,11 60,19 Z" fill="#ef4444" stroke="' + INK + '" stroke-width="2.3" stroke-linejoin="round"/>';
      underBevel =
        '<rect x="14" y="20" width="72" height="16" fill="#94a3b8" opacity="0.45"/>' +
        '<rect x="16" y="62" width="68" height="26" rx="8" fill="#64748b" stroke="#334155" stroke-width="1.8"/>' +
        '<line x1="50" y1="62" x2="50" y2="88" stroke="#334155" stroke-width="2"/>';
      faceExtras =
        '<line x1="30" y1="70" x2="43" y2="70" stroke="' + INK + '" stroke-width="2" stroke-linecap="round"/>' +
        '<line x1="57" y1="70" x2="70" y2="70" stroke="' + INK + '" stroke-width="2" stroke-linecap="round"/>';
      brow = '<path d="M24,38 L41,41" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/><path d="M76,38 L59,41" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>';
    } else if (arch === 'wizard') {
      topFeatures =
        '<polygon points="20,22 50,0 74,22" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>' +
        '<ellipse cx="50" cy="22" rx="40" ry="6" fill="' + base + '" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<polygon points="46,8 54,8 50,15" fill="#fde047"/>';
      underBevel = '<path d="M28,67 Q50,61 72,67 Q66,89 50,90 Q34,89 28,67 Z" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>';
      faceExtras = smile(69);
    } else if (arch === 'explorer') {
      topFeatures =
        '<path d="M25,21 L32,6 Q50,11 68,6 L75,21 Z" fill="#92400e" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>' +
        '<ellipse cx="50" cy="21" rx="42" ry="6.5" fill="#b45309" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<rect x="27" y="16" width="46" height="4" fill="#fbbf24"/>';
      underBevel =
        '<ellipse cx="50" cy="70" rx="18" ry="11" fill="' + muzzle + '"/>' +
        '<polygon points="36,83 64,83 50,90" fill="#dc2626"/>';
      faceExtras = smile(70);
    } else if (arch === 'seraph') {
      topFeatures =
        '<ellipse cx="50" cy="8" rx="22" ry="5.5" fill="none" stroke="' + INK + '" stroke-width="5.5"/>' +
        '<ellipse cx="50" cy="8" rx="22" ry="5.5" fill="none" stroke="#fde047" stroke-width="3"/>' +
        '<path d="M15,40 Q0,28 3,52 Q4,66 15,72 Z" fill="#f8fafc" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>' +
        '<path d="M85,40 Q100,28 97,52 Q96,66 85,72 Z" fill="#f8fafc" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="18" ry="11" fill="' + muzzle + '"/>';
      faceExtras = smile(70);
    } else if (arch === 'royal') {
      topFeatures = crownSvg(0) +
        (hasTok(sId, 'temple|god')
          ? '<circle cx="50" cy="54" r="46" fill="none" stroke="#fde047" stroke-width="2" stroke-dasharray="6 5" opacity="0.75"/>'
          : '');
      underBevel = '<ellipse cx="50" cy="70" rx="20" ry="12" fill="' + muzzle + '"/>';
      faceExtras =
        '<path d="M36,67 Q43,63 50,67 Q57,63 64,67" stroke="' + INK + '" stroke-width="2.8" fill="none" stroke-linecap="round"/>' +
        smile(73);
    } else if (arch === 'cloud_cute') {
      topFeatures =
        '<circle cx="28" cy="21" r="13" fill="' + light + '" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<circle cx="50" cy="14" r="15" fill="' + light + '" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<circle cx="72" cy="21" r="13" fill="' + light + '" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<circle cx="14" cy="48" r="11" fill="' + light + '" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<circle cx="86" cy="48" r="11" fill="' + light + '" stroke="' + INK + '" stroke-width="2.4"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="18" ry="10" fill="#ffffff" opacity="0.65"/>';
      faceExtras = smile(69);
    } else if (arch === 'star_cute') {
      topFeatures =
        '<polygon points="50,0 60,20 82,14 70,34 94,46 74,60 84,82 60,76 50,96 40,76 16,82 26,60 6,46 30,34 18,14 40,20" fill="#fde047" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="16" ry="9" fill="' + muzzle + '"/>';
      faceExtras = smile(69);
    } else if (arch === 'mochi') {
      topFeatures =
        '<circle cx="50" cy="12" r="7" fill="#fb7185" stroke="' + INK + '" stroke-width="2.1"/>' +
        '<ellipse cx="58" cy="9" rx="5" ry="2.5" transform="rotate(-20 58 9)" fill="#22c55e" stroke="' + INK + '" stroke-width="1.6"/>';
      underBevel = '<ellipse cx="50" cy="70" rx="18" ry="10" fill="' + muzzle + '"/>';
      faceExtras = smile(69);
    } else if (arch === 'hero') {
      topFeatures =
        '<polygon points="34,20 40,6 48,16 55,4 64,19" fill="#fde047" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M14,68 L4,84 L20,86 Z" fill="#ef4444" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>' +
        '<path d="M86,68 L96,84 L80,86 Z" fill="#ef4444" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>';
      underBevel = '<path d="M19,43 Q34,37 50,44 Q66,37 81,43 L79,57 Q65,61 50,55 Q35,61 21,57 Z" fill="#1e293b"/>';
      faceExtras = smile(70);
    } else if (arch === 'sun_core') {
      topFeatures =
        '<polygon points="50,0 56,16 70,5 66,22 86,18 75,34 96,42 78,52 94,68 74,70 82,88 64,82 60,98 50,84 40,98 36,82 18,88 26,70 6,68 22,52 4,42 25,34 14,18 34,22 30,5 44,16" fill="#fde047" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/>';
      underBevel = '<circle cx="50" cy="54" r="30" fill="#fef08a" opacity="0.28"/>';
      faceExtras = smile(69);
    } else if (arch === 'alien') {
      topFeatures =
        '<line x1="35" y1="19" x2="29" y2="5" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>' +
        '<circle cx="29" cy="5" r="4.5" fill="#a3e635" stroke="' + INK + '" stroke-width="2"/>' +
        '<line x1="65" y1="19" x2="71" y2="5" stroke="' + INK + '" stroke-width="3" stroke-linecap="round"/>' +
        '<circle cx="71" cy="5" r="4.5" fill="#a3e635" stroke="' + INK + '" stroke-width="2"/>';
      underBevel = '<ellipse cx="50" cy="71" rx="16" ry="9" fill="' + muzzle + '"/>';
      faceExtras =
        '<circle cx="50" cy="30.5" r="4.5" fill="#a3e635" stroke="' + INK + '" stroke-width="1.8"/>' +
        smile(70);
    } else if (arch === 'astronaut') {
      topFeatures =
        '<line x1="78" y1="19" x2="84" y2="6" stroke="' + INK + '" stroke-width="3.2" stroke-linecap="round"/>' +
        '<circle cx="84" cy="6" r="3.8" fill="#38bdf8" stroke="' + INK + '" stroke-width="1.9"/>' +
        '<rect x="8" y="42" width="7" height="20" rx="3.5" fill="#e2e8f0" stroke="' + INK + '" stroke-width="2.2"/>' +
        '<rect x="85" y="42" width="7" height="20" rx="3.5" fill="#e2e8f0" stroke="' + INK + '" stroke-width="2.2"/>';
      underBevel =
        '<rect x="20" y="34" width="60" height="32" rx="14" fill="#0f172a" stroke="#cbd5e1" stroke-width="2.4"/>' +
        '<path d="M26,38.5 Q38,36.5 46,40" stroke="#38bdf8" stroke-width="2.2" fill="none" opacity="0.65" stroke-linecap="round"/>' +
        '<rect x="33" y="72" width="34" height="9" rx="4.5" fill="#e2e8f0" stroke="#475569" stroke-width="1.5"/>';
      faceExtras =
        '<circle cx="42" cy="76.5" r="2.1" fill="#ef4444"/><circle cx="50" cy="76.5" r="2.1" fill="#22c55e"/><circle cx="58" cy="76.5" r="2.1" fill="#38bdf8"/>';
      showCheeks = false;
      suppressDefaultBrow = true;
    } else if (arch === 'cyber') {
      topFeatures =
        '<line x1="50" y1="5" x2="50" y2="19" stroke="' + INK + '" stroke-width="5" stroke-linecap="round"/>' +
        '<line x1="50" y1="5" x2="50" y2="19" stroke="#38bdf8" stroke-width="2.6" stroke-linecap="round"/>' +
        '<circle cx="50" cy="5" r="5" fill="#22d3ee" stroke="' + INK + '" stroke-width="2.1"/>' +
        '<rect x="9" y="42" width="6" height="22" rx="3" fill="#38bdf8" stroke="' + INK + '" stroke-width="2"/>' +
        '<rect x="85" y="42" width="6" height="22" rx="3" fill="#38bdf8" stroke="' + INK + '" stroke-width="2"/>';
      underBevel =
        '<rect x="20" y="36" width="60" height="26" rx="12" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/>' +
        '<rect x="33" y="70" width="34" height="9" rx="4.5" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>';
      faceExtras =
        '<rect x="38" y="72.5" width="6" height="4" rx="1" fill="#22d3ee"/><rect x="47" y="72.5" width="6" height="4" rx="1" fill="#22d3ee"/><rect x="56" y="72.5" width="6" height="4" rx="1" fill="#22d3ee"/>';
      showCheeks = false;
      suppressDefaultBrow = true;
    } else {
      // 'bear' (also default fallback + cartoon_pirate)
      var isBearPirate = hasTok(sId, 'pirate');
      topFeatures =
        '<circle cx="24" cy="22" r="12" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5"/>' +
        '<circle cx="24" cy="22" r="6.2" fill="' + light + '"/>' +
        '<circle cx="76" cy="22" r="12" fill="' + dark + '" stroke="' + INK + '" stroke-width="2.5"/>' +
        '<circle cx="76" cy="22" r="6.2" fill="' + light + '"/>';
      underBevel =
        '<ellipse cx="50" cy="69" rx="19" ry="12.5" fill="' + muzzle + '"/>' +
        (isBearPirate ? '<path d="M14,29 Q50,23 86,29 L86,36 Q50,31 14,36 Z" fill="#dc2626"/>' : '');
      faceExtras =
        '<ellipse cx="50" cy="64" rx="7" ry="4.8" fill="' + INK + '"/>' +
        '<ellipse cx="48.5" cy="62.7" rx="2" ry="1" fill="#ffffff" opacity="0.5"/>' +
        smile(71) +
        (isBearPirate ? '<path d="M22,36 L44,49" stroke="' + INK + '" stroke-width="2.5"/><circle cx="34" cy="49" r="10.5" fill="' + INK + '"/>' : '');
      brow = isBearPirate ? '' : '<ellipse cx="32" cy="36.5" rx="5" ry="2.2" fill="' + dark + '"/><ellipse cx="68" cy="36.5" rx="5" ry="2.2" fill="' + dark + '"/>';
    }
    _suppressDefaultMouth = false;

    var auraShadow = auraCss
      ? 'box-shadow:0 3px 0 ' + INK + ', 0 0 0 3px ' + esc(auraCss.charAt(0) === '#' ? auraCss : '#a855f7') + ';'
      : 'filter:drop-shadow(0 3px 0 ' + INK + ');';

    var bodyFill = isPerson ? skin : base;
    var bodyLight = isPerson ? skinLight : light;
    var defaultBrowColor = isPerson ? '#451a03' : deeper;
    var resolvedBrow = suppressDefaultBrow ? '' : blookBrow(defaultBrowColor, brow);

    var optEyes = String(opts.eyes || '');
    var eyes = blookEyes(optEyes, customEyes, resolvedBrow, showCheeks);

    var customMouthSvg = '';
    if (hasCustomMouth) {
      if (optMouth === 'smile') {
        customMouthSvg = '<path d="M39,69.5 Q50,78.5 61,69.5" stroke="' + INK + '" stroke-width="3" fill="none" stroke-linecap="round"/>';
      } else if (optMouth === 'smirk') {
        customMouthSvg = '<path d="M40,71.5 Q53,75 62,67" stroke="' + INK + '" stroke-width="3" fill="none" stroke-linecap="round"/>';
      } else if (optMouth === 'cat') {
        customMouthSvg = '<path d="M38,69.5 Q44,76 50,69.5 Q56,76 62,69.5" stroke="' + INK + '" stroke-width="2.8" fill="none" stroke-linecap="round"/>';
      } else if (optMouth === 'open') {
        customMouthSvg = '<path d="M38,66.5 Q50,82 62,66.5 Z" fill="#991b1b" stroke="' + INK + '" stroke-width="2.2" stroke-linejoin="round"/><path d="M43,73.5 Q50,77 57,73.5" stroke="#fb7185" stroke-width="2.8" fill="none" stroke-linecap="round"/>';
      }
    }

    var optGlasses = String(opts.glasses || '');
    var customGlassesSvg = '';
    if (optGlasses === 'shades') {
      customGlassesSvg =
        '<rect x="17" y="38.5" width="29" height="19" rx="6.5" fill="#18181b" stroke="' + INK + '" stroke-width="2.2"/>' +
        '<rect x="54" y="38.5" width="29" height="19" rx="6.5" fill="#18181b" stroke="' + INK + '" stroke-width="2.2"/>' +
        '<rect x="45" y="45" width="10" height="4.5" fill="#18181b"/>' +
        '<path d="M22,44 L33,44" stroke="#94a3b8" stroke-width="2.2" stroke-linecap="round"/>' +
        '<path d="M59,44 L70,44" stroke="#94a3b8" stroke-width="2.2" stroke-linecap="round"/>';
    } else if (optGlasses === 'visor') {
      customGlassesSvg =
        '<rect x="18" y="38" width="64" height="21" rx="10" fill="' + INK + '" stroke="#38bdf8" stroke-width="2.2"/>' +
        '<rect x="25" y="45.5" width="50" height="6" rx="3" fill="#22d3ee"/>';
    } else if (optGlasses === 'round') {
      customGlassesSvg =
        '<circle cx="34" cy="49" r="12.5" fill="rgba(255,255,255,0.18)" stroke="' + INK + '" stroke-width="2.8"/>' +
        '<circle cx="66" cy="49" r="12.5" fill="rgba(255,255,255,0.18)" stroke="' + INK + '" stroke-width="2.8"/>' +
        '<line x1="46.5" y1="49" x2="53.5" y2="49" stroke="' + INK + '" stroke-width="2.8"/>';
    }

    var optHat = String(opts.hat || '');
    var customHatSvg = '';
    if (optHat === 'cap') {
      customHatSvg =
        '<path d="M15,29 Q18,6 50,6 Q82,6 85,29 Z" fill="#2563eb" stroke="' + INK + '" stroke-width="2.5" stroke-linejoin="round"/>' +
        '<path d="M55,21 L93,23 Q96,30 85,32 L55,30 Z" fill="#1d4ed8" stroke="' + INK + '" stroke-width="2.4" stroke-linejoin="round"/>' +
        '<path d="M26,16 Q46,11 66,16" stroke="#60a5fa" stroke-width="2.4" fill="none" stroke-linecap="round"/>';
    } else if (optHat === 'crown') {
      customHatSvg = crownSvg(0);
    } else if (optHat === 'beanie') {
      customHatSvg =
        '<path d="M14,32 Q18,6 50,6 Q82,6 86,32 Z" fill="#ef4444" stroke="' + INK + '" stroke-width="2.5"/>' +
        '<rect x="12" y="24" width="76" height="10" rx="5" fill="#dc2626" stroke="' + INK + '" stroke-width="2.4"/>' +
        '<circle cx="50" cy="6" r="6" fill="#fca5a5" stroke="' + INK + '" stroke-width="2.2"/>';
    } else if (optHat === 'headset') {
      customHatSvg =
        '<path d="M13,48 Q11,5 50,5 Q89,5 87,48" stroke="' + INK + '" stroke-width="8.5" fill="none" stroke-linecap="round"/>' +
        '<path d="M13,48 Q11,5 50,5 Q89,5 87,48" stroke="#8b5cf6" stroke-width="4.5" fill="none" stroke-linecap="round"/>' +
        '<rect x="4" y="38" width="12" height="25" rx="6" fill="#8b5cf6" stroke="' + INK + '" stroke-width="2.3"/>' +
        '<rect x="84" y="38" width="12" height="25" rx="6" fill="#8b5cf6" stroke="' + INK + '" stroke-width="2.3"/>' +
        '<rect x="7" y="43" width="4" height="15" rx="2" fill="#22d3ee"/>' +
        '<rect x="89" y="43" width="4" height="15" rx="2" fill="#22d3ee"/>';
    } else if (optHat === 'chef') {
      customHatSvg =
        '<circle cx="32" cy="14" r="12" fill="#ffffff" stroke="' + INK + '" stroke-width="2.3"/>' +
        '<circle cx="50" cy="10" r="14" fill="#ffffff" stroke="' + INK + '" stroke-width="2.3"/>' +
        '<circle cx="68" cy="14" r="12" fill="#ffffff" stroke="' + INK + '" stroke-width="2.3"/>' +
        '<circle cx="32" cy="15" r="10.5" fill="#ffffff"/>' +
        '<circle cx="50" cy="11" r="12.5" fill="#ffffff"/>' +
        '<circle cx="68" cy="15" r="10.5" fill="#ffffff"/>' +
        '<rect x="20" y="18" width="60" height="12" rx="4" fill="#e2e8f0" stroke="' + INK + '" stroke-width="2.3"/>';
    }

    var svg =
      '<svg width="' + sz + '" height="' + sz + '" viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg" style="display:block;overflow:visible;">' +
      topFeatures +
      blookBody(gid, bodyFill, bodyLight, underBevel) +
      blookFace(faceExtras, eyes, customMouthSvg, customGlassesSvg) +
      customHatSvg +
      '</svg>';

    var accHtml = accEmoji
      ? '<span style="position:absolute;top:-7px;right:-7px;font-size:' + Math.round(sz * 0.42) + 'px;line-height:1;filter:drop-shadow(0 2px 0 rgba(0,0,0,0.32));z-index:3;">' + esc(accEmoji) + '</span>'
      : '';

    return '<span class="blook-cartoon-anim" style="position:relative;display:inline-flex;align-items:center;justify-content:center;width:' + sz + 'px;height:' + sz + 'px;border-radius:18%;' + auraShadow + '">' + svg + accHtml + '</span>';
  };
})();
