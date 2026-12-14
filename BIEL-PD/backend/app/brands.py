

# brand -> {"tokens": names attackers type, "domains": registrable domains the brand really uses}
BRANDS: dict[str, dict] = {
    "paypal": {"tokens": ["paypal"], "domains": ["paypal.com", "paypal.me", "paypalobjects.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.in", "paypal.com.au", "paypal.ca", "braintreepayments.com", "venmo.com"]},
    "google": {"tokens": ["google", "gmail", "youtube"], "domains": ["google.com", "gmail.com", "youtube.com", "youtu.be", "goo.gl", "g.co", "gstatic.com", "googleapis.com", "googlevideo.com", "withgoogle.com", "android.com", "chrome.com", "blogger.com", "google.co.uk", "google.co.in", "google.de", "google.fr", "google.ca", "google.com.au", "google.co.jp", "google.es", "google.it", "google.com.br", "google.nl", "google.ru", "google.com.sg", "google.ae", "google.com.mx", "googlemail.com", "googleblog.com"]},
    "microsoft": {"tokens": ["microsoft", "office365", "outlook", "onedrive", "microsoftonline", "hotmail"], "domains": ["microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com", "msn.com", "bing.com", "azure.com", "windows.com", "xbox.com", "skype.com", "microsoftstore.com", "sharepoint.com", "msftconnecttest.com", "hotmail.com", "windowsupdate.com", "visualstudio.com", "onedrive.com", "1drv.ms", "msauth.net", "msftauth.net", "office.net", "azureedge.net"]},
    "apple": {"tokens": ["apple", "appleid", "icloud", "itunes"], "domains": ["apple.com", "icloud.com", "me.com", "itunes.com", "cdn-apple.com", "mzstatic.com", "apple.news", "applemusic.com"]},
    "amazon": {"tokens": ["amazon", "amazonprime"], "domains": ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.fr", "amazon.ca", "amazon.co.jp", "amazon.com.au", "amazon.es", "amazon.it", "amazon.com.mx", "amazon.com.br", "amazon.nl", "amazon.ae", "amazon.sg", "amazon.sa", "amazon.eg", "amazon.se", "amazon.pl", "amazon.com.tr", "amazon.cn", "amazonaws.com", "amazon.dev", "a.co", "amzn.to", "amzn.com", "amzn.in", "primevideo.com", "audible.com", "twitch.tv", "aboutamazon.com", "amazonpay.in", "amazon.science"]},
    "facebook": {"tokens": ["facebook", "messenger"], "domains": ["facebook.com", "fb.com", "fb.me", "fb.watch", "messenger.com", "meta.com", "facebook.net", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net", "wa.me", "oculus.com"]},
    "instagram": {"tokens": ["instagram"], "domains": ["instagram.com", "cdninstagram.com", "instagr.am"]},
    "whatsapp": {"tokens": ["whatsapp"], "domains": ["whatsapp.com", "whatsapp.net", "wa.me"]},
    "netflix": {"tokens": ["netflix"], "domains": ["netflix.com", "nflxext.com", "nflximg.net", "nflxvideo.net", "nflxso.net", "netflix.net"]},
    "linkedin": {"tokens": ["linkedin"], "domains": ["linkedin.com", "lnkd.in", "licdn.com"]},
    "dropbox": {"tokens": ["dropbox"], "domains": ["dropbox.com", "db.tt", "dropboxstatic.com", "getdropbox.com", "dropboxapi.com"]},
    "adobe": {"tokens": ["adobe", "acrobat"], "domains": ["adobe.com", "acrobat.com", "adobelogin.com", "adobe.io", "typekit.net", "behance.net", "adobeccstatic.com"]},
    "steam": {"tokens": ["steam", "steampowered", "steamcommunity"], "domains": ["steampowered.com", "steamcommunity.com", "steamstatic.com", "valvesoftware.com", "steamgames.com"]},
    "binance": {"tokens": ["binance"], "domains": ["binance.com", "binance.us", "bnbstatic.com", "binance.org", "binance.me"]},
    "coinbase": {"tokens": ["coinbase"], "domains": ["coinbase.com", "cbhq.net"]},
    "metamask": {"tokens": ["metamask"], "domains": ["metamask.io", "consensys.net", "consensys.io"]},
    "dhl": {"tokens": ["dhl"], "domains": ["dhl.com", "dhl.de", "dhl.co.uk", "dhl.fr", "dhl.es", "dhl.it", "dhl.nl", "dhl.com.au", "dhl.co.in", "dhlparcel.nl", "dhlecommerce.com"]},
    "fedex": {"tokens": ["fedex"], "domains": ["fedex.com", "fedex.com.au"]},
    "ups": {"tokens": ["ups"], "domains": ["ups.com", "upsrow.com"]},
    "usps": {"tokens": ["usps"], "domains": ["usps.com", "usps.gov"]},
    "chase": {"tokens": ["chase", "jpmorgan"], "domains": ["chase.com", "jpmorganchase.com", "jpmorgan.com", "chasebank.com"]},
    "wellsfargo": {"tokens": ["wellsfargo"], "domains": ["wellsfargo.com", "wf.com", "wellsfargoadvisors.com"]},
    "bankofamerica": {"tokens": ["bankofamerica", "bofa"], "domains": ["bankofamerica.com", "bofa.com", "merrilledge.com", "ml.com", "mymerrill.com"]},
    "citibank": {"tokens": ["citibank", "citibanamex"], "domains": ["citi.com", "citibank.com", "citibankonline.com", "citigroup.com", "citibank.co.in", "banamex.com"]},
    "hsbc": {"tokens": ["hsbc"], "domains": ["hsbc.com", "hsbc.co.uk", "hsbc.co.in", "hsbc.com.hk", "hsbc.ca", "hsbc.com.au", "hsbc.com.sg", "hsbc.com.mx", "hsbc.fr", "hsbc.ae", "hsbcnet.com", "hsbc.com.cn"]},
    "barclays": {"tokens": ["barclays"], "domains": ["barclays.co.uk", "barclays.com", "barclaycard.co.uk", "barclaycard.com", "barclaysus.com"]},
    "santander": {"tokens": ["santander"], "domains": ["santander.com", "santander.co.uk", "santanderbank.com", "santander.com.br", "santander.com.mx", "santander.es"]},
    "lloyds": {"tokens": ["lloydsbank", "lloyds"], "domains": ["lloydsbank.com", "lloydsbank.co.uk", "lloydsbankinggroup.com"]},
    "natwest": {"tokens": ["natwest"], "domains": ["natwest.com", "rbs.co.uk", "natwestgroup.com"]},
    "americanexpress": {"tokens": ["americanexpress", "amex"], "domains": ["americanexpress.com", "aexp.com", "amex.com", "americanexpress.co.uk", "amexgbt.com"]},
    "capitalone": {"tokens": ["capitalone"], "domains": ["capitalone.com", "capitalone.ca", "capitalone.co.uk"]},
    "usaa": {"tokens": ["usaa"], "domains": ["usaa.com"]},
    "visa": {"tokens": ["visa"], "domains": ["visa.com", "visa.co.in", "visa.co.uk", "visa.ca", "visaeurope.com"]},
    "mastercard": {"tokens": ["mastercard"], "domains": ["mastercard.com", "mastercard.us", "mastercardservices.com"]},
    "stripe": {"tokens": ["stripe"], "domains": ["stripe.com", "stripe.network", "stripecdn.com"]},
    "paytm": {"tokens": ["paytm"], "domains": ["paytm.com", "paytmbank.com", "paytmmall.com", "paytm.in"]},
    "phonepe": {"tokens": ["phonepe"], "domains": ["phonepe.com"]},
    "sbi": {"tokens": ["sbi", "onlinesbi"], "domains": ["onlinesbi.com", "onlinesbi.sbi", "sbi.co.in", "sbi.bank.in", "sbicard.com", "sbilife.co.in", "sbimf.com", "bank.sbi"]},
    "hdfc": {"tokens": ["hdfcbank", "hdfc"], "domains": ["hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcsec.com", "hdfcergo.com"]},
    "icici": {"tokens": ["icicibank", "icici"], "domains": ["icicibank.com", "icici.com", "icicidirect.com", "icicisecurities.com", "icicilombard.com", "iciciprulife.com"]},
    "axisbank": {"tokens": ["axisbank"], "domains": ["axisbank.com", "axis.bank.in", "axismf.com"]},
    "kotak": {"tokens": ["kotak"], "domains": ["kotak.com", "kotakmahindrabank.com", "kotaksecurities.com"]},
    "irs": {"tokens": ["irs"], "domains": ["irs.gov"]},
    "docusign": {"tokens": ["docusign"], "domains": ["docusign.com", "docusign.net"]},
    "zoom": {"tokens": ["zoom"], "domains": ["zoom.us", "zoom.com", "zoomgov.com"]},
    "slack": {"tokens": ["slack"], "domains": ["slack.com", "slack-edge.com", "slack-files.com"]},
    "github": {"tokens": ["github"], "domains": ["github.com", "githubusercontent.com", "github.io", "githubassets.com"]},
    "gitlab": {"tokens": ["gitlab"], "domains": ["gitlab.com", "gitlab.io"]},
    "twitter": {"tokens": ["twitter"], "domains": ["twitter.com", "x.com", "t.co", "twimg.com"]},
    "tiktok": {"tokens": ["tiktok"], "domains": ["tiktok.com", "tiktokv.com", "tiktokcdn.com"]},
    "telegram": {"tokens": ["telegram"], "domains": ["telegram.org", "t.me", "telegram.me", "telegra.ph"]},
    "discord": {"tokens": ["discord"], "domains": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"]},
    "spotify": {"tokens": ["spotify"], "domains": ["spotify.com", "scdn.co", "spotifycdn.com"]},
    "ebay": {"tokens": ["ebay"], "domains": ["ebay.com", "ebay.co.uk", "ebay.in", "ebay.de", "ebay.com.au", "ebay.ca", "ebay.fr", "ebay.it", "ebay.es", "ebay-kleinanzeigen.de", "ebaystatic.com", "ebayimg.com", "ebayinc.com"]},
    "walmart": {"tokens": ["walmart"], "domains": ["walmart.com", "walmart.ca", "walmartimages.com", "walmart.com.mx"]},
    "aliexpress": {"tokens": ["aliexpress", "alibaba"], "domains": ["aliexpress.com", "alibaba.com", "alibabacloud.com", "alicdn.com", "aliyun.com", "alipay.com", "taobao.com", "tmall.com", "1688.com"]},
    "booking": {"tokens": ["booking"], "domains": ["booking.com", "bstatic.com"]},
    "airbnb": {"tokens": ["airbnb"], "domains": ["airbnb.com", "airbnb.co.uk", "airbnb.co.in", "airbnb.ca", "airbnb.com.au", "airbnb.fr", "airbnb.de", "airbnb.es", "airbnb.it", "muscache.com"]},
    "uber": {"tokens": ["uber"], "domains": ["uber.com", "ubereats.com", "uber.org"]},
    "shopify": {"tokens": ["shopify"], "domains": ["shopify.com", "myshopify.com", "shopifycdn.com", "shopifycloud.com"]},
    "roblox": {"tokens": ["roblox"], "domains": ["roblox.com", "rbxcdn.com"]},
    "epicgames": {"tokens": ["epicgames"], "domains": ["epicgames.com", "unrealengine.com", "fortnite.com"]},
    "cashapp": {"tokens": ["cashapp"], "domains": ["cash.app", "cashapp.com", "square.com", "squareup.com"]},
    "venmo": {"tokens": ["venmo"], "domains": ["venmo.com"]},
    "zelle": {"tokens": ["zellepay"], "domains": ["zellepay.com", "zelle.com"]},
    "norton": {"tokens": ["norton"], "domains": ["norton.com", "nortonlifelock.com", "gen.digital"]},
    "mcafee": {"tokens": ["mcafee"], "domains": ["mcafee.com"]},
    "geeksquad": {"tokens": ["geeksquad"], "domains": ["geeksquad.com", "bestbuy.com"]},
    "robinhood": {"tokens": ["robinhood"], "domains": ["robinhood.com"]},
    "blockchain": {"tokens": ["blockchain"], "domains": ["blockchain.com", "blockchain.info"]},
    "trustwallet": {"tokens": ["trustwallet"], "domains": ["trustwallet.com"]},
    "ledger": {"tokens": ["ledger"], "domains": ["ledger.com"]},
    "indiapost": {"tokens": ["indiapost"], "domains": ["indiapost.gov.in"]},
}

# Extra well-known sites that are not brand-impersonation targets but are useful to
# recognise so that ordinary browsing is not met with "unknown site" noise.
WELL_KNOWN_DOMAINS: set[str] = {
    "wikipedia.org", "wikimedia.org", "mozilla.org", "python.org", "stackoverflow.com", "stackexchange.com",
    "reddit.com", "nytimes.com", "bbc.com", "bbc.co.uk", "cnn.com", "theguardian.com", "reuters.com", "bloomberg.com",
    "wsj.com", "forbes.com", "medium.com", "quora.com", "pinterest.com", "tumblr.com", "wordpress.com", "wordpress.org",
    "ieee.org", "acm.org", "arxiv.org", "springer.com", "sciencedirect.com", "elsevier.com", "nature.com", "science.org",
    "researchgate.net", "scholar.google.com", "nih.gov", "who.int", "cdc.gov", "nasa.gov", "mit.edu", "harvard.edu",
    "stanford.edu", "ox.ac.uk", "cam.ac.uk", "openai.com", "anthropic.com", "claude.ai", "npmjs.com", "pypi.org",
    "cloudflare.com", "mozilla.com", "w3.org", "ietf.org", "oracle.com", "ibm.com", "intel.com", "nvidia.com", "amd.com",
    "samsung.com", "sony.com", "dell.com", "hp.com", "lenovo.com", "cisco.com", "salesforce.com", "atlassian.com",
    "notion.so", "figma.com", "canva.com", "trello.com", "asana.com", "zendesk.com", "hubspot.com", "mailchimp.com",
    "godaddy.com", "namecheap.com", "bing.com", "duckduckgo.com", "yahoo.com", "baidu.com", "yandex.com", "ask.com",
    "imdb.com", "hulu.com", "disneyplus.com", "hbomax.com", "twitch.tv", "vimeo.com", "dailymotion.com", "soundcloud.com",
    "target.com", "bestbuy.com", "costco.com", "homedepot.com", "lowes.com", "ikea.com", "etsy.com", "flipkart.com",
    "myntra.com", "swiggy.com", "zomato.com", "irctc.co.in", "uidai.gov.in", "incometax.gov.in", "india.gov.in",
    "gov.uk", "usa.gov", "europa.eu", "un.org", "weather.com", "accuweather.com", "tripadvisor.com", "expedia.com",
    "wise.com", "revolut.com", "monzo.com", "klarna.com", "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
    "duolingo.com", "grammarly.com", "zoom.com", "webex.com", "teams.microsoft.com", "overleaf.com", "kaggle.com",
    "huggingface.co", "tensorflow.org", "pytorch.org", "scikit-learn.org", "pandas.pydata.org", "numpy.org", "fastapi.tiangolo.com",
    "reactjs.org", "react.dev", "vitejs.dev", "nodejs.org", "docker.com", "kubernetes.io", "aws.amazon.com", "bitbucket.org",
    "example.com", "example.org", "example.net",
}

# Services that host content for anyone. Phishing is frequently published here, so the
# parent company being trusted says nothing about a specific page on it.
USER_CONTENT_HOSTS: tuple[str, ...] = (
    "sites.google.com", "docs.google.com", "forms.gle", "drive.google.com", "storage.googleapis.com",
    "storage.cloud.google.com", "script.google.com", "googleusercontent.com", "firebaseapp.com", "web.app",
    "appspot.com", "run.app", "sharepoint.com", "onedrive.live.com", "1drv.ms", "blob.core.windows.net",
    "azurewebsites.net", "azurestaticapps.net", "s3.amazonaws.com", "amazonaws.com", "cloudfront.net",
    "github.io", "githubusercontent.com", "gitlab.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "herokuapp.com", "glitch.me", "repl.co", "replit.app", "onrender.com", "fly.dev", "surge.sh", "ngrok.io",
    "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "duckdns.org", "no-ip.org", "ddns.net",
    "blogspot.com", "weebly.com", "wixsite.com", "wix.com", "webflow.io", "000webhostapp.com", "infinityfreeapp.com",
    "epizy.com", "rf.gd", "byethost.com", "wordpress.com", "square.site", "godaddysites.com", "carrd.co",
    "notion.site", "typeform.com", "jotform.com", "formstack.com", "cognitoforms.com", "canva.com", "my.canva.site",
    "dropbox.com", "weebly.com", "yolasite.com", "jimdofree.com", "strikingly.com", "mystrikingly.com",
    "webcindario.com", "myportfolio.com", "tumblr.com", "medium.com", "bubbleapps.io", "softr.app", "framer.app",
    "framer.website", "lovable.app", "bolt.host", "teachable.com", "hubspotpagebuilder.com",
)

URL_SHORTENERS: set[str] = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "lnkd.in", "bl.ink", "short.io", "shorte.st", "adf.ly",
    "v.gd", "clck.ru", "qr.ae", "qrco.de", "l.ead.me", "linktr.ee", "soo.gd", "trib.al", "tr.im", "snip.ly",
    "x.co", "u.to", "urlzs.com", "2u.pw", "han.gl", "mcaf.ee", "amzn.to", "a.co", "fb.me", "wa.me", "youtu.be",
    "dlvr.it", "ift.tt", "po.st", "su.pr", "cli.re", "yourls.org", "git.io", "zpr.io", "lnk.bio", "kutt.it",
}
# Shorteners operated by the brand itself are fine for that brand but still hide the destination.
FIRST_PARTY_SHORTENERS = {"amzn.to", "a.co", "fb.me", "wa.me", "youtu.be", "lnkd.in", "t.co", "goo.gl", "git.io"}

# Top-level domains with disproportionate abuse in public phishing feeds (cheap or free
# registrations). A TLD alone is weak evidence; it is only a modest signal.
TLDS_HIGH_ABUSE = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "cc", "ws", "pw", "top", "xyz", "click", "link", "icu", "cyou",
    "buzz", "sbs", "cfd", "rest", "monster", "support", "work", "country", "kim", "loan", "men", "party",
    "review", "stream", "download", "racing", "win", "bid", "trade", "date", "faith", "science", "accountant",
    "cricket", "gdn", "mom", "lol", "quest", "hair", "beauty", "skin", "makeup", "autos", "boats", "yachts",
    "bond", "uno", "vip", "wang", "zone", "fit", "live", "site", "online", "store", "shop", "app", "digital", "today",
}
# Of the above, the ones that are overwhelmingly abused rather than merely popular.
TLDS_VERY_HIGH_ABUSE = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "cc", "ws", "pw", "top", "click", "icu", "cyou", "buzz", "sbs",
    "cfd", "rest", "monster", "support", "country", "kim", "loan", "men", "party", "review", "stream", "download",
    "racing", "win", "bid", "trade", "date", "faith", "gdn", "quest", "bond", "uno", "wang", "zone",
}

STRONG_KEYWORDS = {
    "login", "logon", "signin", "sign-in", "log-in", "verify", "verification", "validate", "validation", "password",
    "passwd", "credential", "wallet", "suspend", "suspended", "unlock", "recover", "recovery", "authenticate",
    "authentication", "billing", "confirm", "confirmation", "banking", "webscr", "cmd=_login", "ebayisapi",
    "security-check", "securitycheck", "reactivate", "reactivation", "restore", "unusual-activity", "limited",
    "expire", "expired", "resolve", "dispute", "refund", "claim", "reward", "giveaway", "airdrop", "seedphrase",
    "seed-phrase", "2fa", "otp",
}
WEAK_KEYWORDS = {"secure", "security", "account", "update", "support", "service", "services", "help", "online",
                 "customer", "portal", "alert", "notice", "official", "center", "access", "myaccount", "payment", "pay"}

EXECUTABLE_EXTENSIONS = {".exe", ".scr", ".msi", ".bat", ".cmd", ".com", ".apk", ".jar", ".vbs", ".js", ".hta",
                         ".lnk", ".iso", ".img", ".dmg", ".pkg", ".ps1", ".wsf", ".cpl", ".reg", ".dll"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}
REDIRECT_PARAMS = {"url", "redirect", "redirect_uri", "redirecturl", "redirect_url", "next", "goto", "continue",
                   "return", "returnurl", "return_url", "dest", "destination", "target", "link", "out", "r", "u", "q", "to"}

# Confusable characters that attackers substitute for Latin letters in internationalised domains.
CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ь": "b", "ѵ": "v",
    "ɡ": "g", "ᴀ": "a", "ᴅ": "d", "ᴇ": "e", "ᴏ": "o", "ᴘ": "p", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "υ": "u", "τ": "t", "ε": "e", "β": "b", "χ": "x", "γ": "y",
    # Latin look-alikes
    "ı": "i", "ɑ": "a", "ⅼ": "l", "ǀ": "l", "ɩ": "i", "ƅ": "b", "ƞ": "n", "ɴ": "n", "ʀ": "r", "ɢ": "g",
}


_DISPLAY_NAMES = {
    "paypal": "PayPal", "whatsapp": "WhatsApp", "linkedin": "LinkedIn", "youtube": "YouTube", "wellsfargo": "Wells Fargo",
    "bankofamerica": "Bank of America", "americanexpress": "American Express", "capitalone": "Capital One",
    "metamask": "MetaMask", "docusign": "DocuSign", "github": "GitHub", "gitlab": "GitLab", "tiktok": "TikTok",
    "ebay": "eBay", "aliexpress": "AliExpress", "airbnb": "Airbnb", "hsbc": "HSBC", "sbi": "SBI", "hdfc": "HDFC",
    "icici": "ICICI", "irs": "IRS", "dhl": "DHL", "ups": "UPS", "usps": "USPS", "fedex": "FedEx", "paytm": "Paytm",
    "phonepe": "PhonePe", "natwest": "NatWest", "cashapp": "Cash App", "epicgames": "Epic Games", "axisbank": "Axis Bank",
    "citibank": "Citibank", "mcafee": "McAfee", "usaa": "USAA", "trustwallet": "Trust Wallet", "geeksquad": "Geek Squad",
    "indiapost": "India Post", "lloyds": "Lloyds",
}


def display_name(brand: str) -> str:
    return _DISPLAY_NAMES.get(brand, brand.title())
