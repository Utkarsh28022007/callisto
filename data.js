/**
 * PhishLens Reference Data: Trusted Brands & Educational Lessons
 * Edit BRANDS[5] ("Your University") to customize for your campus deployment.
 */
(function (root) {
  'use strict';

  var BRANDS = [
    {
      id: 'hdfc',
      name: 'HDFC Bank',
      domains: ['hdfcbank.com'],
      keywords: ['hdfcbank', 'hdfc'],
      mentions: ['hdfc bank', 'hdfcbank', 'hdfc']
    },
    {
      id: 'sbi',
      name: 'SBI',
      domains: ['sbi.co.in', 'onlinesbi.sbi'],
      keywords: ['onlinesbi', 'sbi'],
      mentions: ['state bank of india', 'onlinesbi', 'sbi']
    },
    {
      id: 'amazon',
      name: 'Amazon',
      domains: ['amazon.in', 'amazon.com'],
      keywords: ['amazon'],
      mentions: ['amazon.in', 'amazon.com', 'amazon']
    },
    {
      id: 'indiapost',
      name: 'India Post',
      domains: ['indiapost.gov.in'],
      keywords: ['indiapost', 'speedpost'],
      mentions: ['india post', 'indiapost', 'speed post']
    },
    {
      id: 'paytm',
      name: 'Paytm',
      domains: ['paytm.com'],
      keywords: ['paytm'],
      mentions: ['paytm']
    },
    {
      // Easy to customize for your university name and official .ac.in domain
      id: 'youruni',
      name: 'Your University',
      domains: ['youruni.ac.in'],
      keywords: ['youruni'],
      mentions: ['your university', 'youruni']
    }
  ];

  var LESSONS = {
    noHttps: {
      title: 'Unencrypted Link (No HTTPS)',
      what: 'This link uses plain HTTP or lacks HTTPS encryption, so traffic is not protected in transit.',
      why: 'Many rushed scam sites skip TLS setup, though attackers also get free HTTPS certificates—so HTTPS alone never guarantees a site is safe.',
      doInstead: 'Check who actually owns the registered domain first, and never enter passwords or payment details on plain HTTP pages.'
    },
    ipHost: {
      title: 'Raw IP Address Instead of Domain',
      what: 'The link goes directly to a numeric IP address like 198.51.100.42 rather than a real brand domain name.',
      why: 'Legitimate banks, shops, and universities never ask customers to log in through raw IP addresses; scammers use them to hide disposable servers.',
      doInstead: 'Avoid clicking IP-based links in messages and always navigate to the service using its official domain or app.'
    },
    port: {
      title: 'Unusual Port Number in URL',
      what: 'The URL explicitly specifies a non-standard network port such as :8080 after the host.',
      why: 'Official consumer websites run on standard web ports without showing port numbers; custom ports often point to temporary or compromised servers.',
      doInstead: 'Treat any link with a port number after the website name as suspicious and open the official website manually.'
    },
    atSign: {
      title: '@ Sign Hiding the Real Destination',
      what: 'The URL contains an @ symbol before the host, putting a fake domain in the username field.',
      why: 'Everything before @ is treated as login credentials while the browser actually connects to the domain after @, tricking quick readers.',
      doInstead: 'Look strictly at what sits after @ and before the first slash, or better yet, ignore the link entirely.'
    },
    subdomains: {
      title: 'Deeply Nested Subdomains',
      what: 'The address stacks three or more subdomain labels in front of the real registered domain.',
      why: 'Attackers add extra labels like brand.co.in at the start so the real attacker-owned domain gets pushed off a phone screen.',
      doInstead: 'Read domains right to left before the first single slash—only the final domain and suffix tell you who owns it.'
    },
    riskyTld: {
      title: 'High-Risk Cheap Domain Extension',
      what: 'The website ends in a domain extension heavily abused in phishing campaigns, such as .xyz, .top, or .click.',
      why: 'Throwaway extensions cost pennies and require minimal verification, making them popular for short-lived scam pages.',
      doInstead: 'Verify whether your bank, postal service, or campus actually uses that extension—official institutions rarely do.'
    },
    shortener: {
      title: 'Shortened Link Masking Destination',
      what: 'Services like bit.ly or tinyurl.com compress a link so you cannot see the real website before tapping.',
      why: 'Scammers hide suspicious domains behind short links, especially in SMS messages where space feels tight.',
      doInstead: 'Be cautious when a shortener is paired with urgent demands or payments, and confirm through an official app instead.'
    },
    punycode: {
      title: 'Punycode or Non-ASCII Domain',
      what: 'The domain starts with xn-- or contains non-ASCII characters disguised to resemble familiar English letters.',
      why: 'Internationalized domain encoding lets attackers register look-alike addresses that appear identical to real brands at a glance.',
      doInstead: 'Inspect the characters closely or type the official domain manually rather than tapping unfamiliar links.'
    },
    mixedScript: {
      title: 'Cyrillic or Greek Homoglyph Characters',
      what: 'The web address swaps standard Latin letters with visually identical Cyrillic or Greek characters.',
      why: 'Characters like Cyrillic "а" or "о" look indistinguishable from Latin letters on mobile screens while routing to an attacker site.',
      doInstead: 'Never trust a link that mixes alphabets; always type your bank or store address directly into your browser.'
    },
    hyphens: {
      title: 'Excessive Hyphens in Domain',
      what: 'The hostname strings together three or more hyphens such as secure-account-kyc-update.',
      why: 'Since scammers cannot register the real brand domain, they chain descriptive words with hyphens to sound official.',
      doInstead: 'Remember that official services keep domains short and clean, such as hdfcbank.com rather than multi-word hyphenated sites.'
    },
    longUrl: {
      title: 'Unusually Long Web Address',
      what: 'The link exceeds 75 characters, often packed with tracking tokens or misleading path segments.',
      why: 'Long URLs overflow mobile screens and distract users from inspecting the true domain owner.',
      doInstead: 'Scroll back to inspect the main domain before the first slash, or open the official site via a bookmark.'
    },
    keywords: {
      title: 'Action Keywords Inside Hostname',
      what: 'The website hostname itself includes bait words like login, verify, secure, kyc, or claim.',
      why: 'Adding reassuring words like "secure" or "verify" in the domain name creates a false sense of authenticity.',
      doInstead: 'Judge a link by its exact registered domain, not by reassuring words placed in subdomains or domain prefixes.'
    },
    brandSubdomain: {
      title: 'Brand Name Hidden in Subdomain',
      what: 'A trusted brand name appears on the left as a subdomain while an unrelated domain sits on the right.',
      why: 'Anyone who owns evil.top can freely create hdfcbank.com.evil.top to fool people reading left-to-right.',
      doInstead: 'Focus only on the registered domain right before the first slash; ignore brand names sitting to its left.'
    },
    brandLookalike: {
      title: 'Look-Alike or Typosquatted Brand Domain',
      what: 'The domain mimics a real brand using swapped characters like 0 for o, rn for m, or added words.',
      why: 'Small visual tweaks like amaz0n-delivery.com or paytrn.com slip past quick glances on small smartphone screens.',
      doInstead: 'Compare the domain letter by letter against the official website, or use the company’s official mobile app.'
    },
    brandMismatch: {
      title: 'Message Brand Does Not Match Link',
      what: 'The message claims to be from a known organization, yet none of its links go to that brand’s real domain.',
      why: 'Genuine alerts from banks, stores, or universities point to their own verified domains—not third-party or look-alike sites.',
      doInstead: 'Contact the named organization via its official website, app, or helpline printed on your card.'
    },
    cred: {
      title: 'Request for OTP, PIN, CVV, or Password',
      what: 'The message asks you to share, enter, or confirm sensitive secrets such as an OTP, PIN, CVV, or password.',
      why: 'Real banks and service providers never ask you to hand over one-time codes or card security numbers via links or messages.',
      doInstead: 'Keep OTPs, PINs, CVVs, and passwords strictly private—even if the sender sounds polite or urgent.'
    },
    kyc: {
      title: 'Urgent KYC or ID Verification Bait',
      what: 'The message pressures you to update KYC, Aadhaar, or PAN details right away through a link.',
      why: 'KYC fears are widely exploited to rush victims into entering banking credentials on fake verification portals.',
      doInstead: 'Check your KYC status directly inside your bank’s official app or visit a branch in person.'
    },
    urgency: {
      title: 'Artificial Time Pressure and Urgency',
      what: 'Phrases like "within 24 hours", "immediately", or "expires today" push you to act before thinking.',
      why: 'Scammers create panic so you tap links and submit details without pausing to verify the sender.',
      doInstead: 'Slow down whenever a message rushes you—legitimate institutions allow time and offer official in-app verification.'
    },
    threat: {
      title: 'Threats of Account Closure or Legal Action',
      what: 'The message threatens account suspension, disconnection, penalties, or legal trouble if you do not comply.',
      why: 'Fear shuts down careful judgment and makes people follow instructions quickly to avoid losing access or utilities.',
      doInstead: 'Verify account or utility status independently through official customer care before taking any action.'
    },
    reward: {
      title: 'Too-Good-To-Be-True Prize or Refund',
      what: 'The message promises unexpected cashbacks, lottery wins, scholarships, gifts, or surprise refunds.',
      why: 'Excitement lowers skepticism, tempting people to click unknown links or pay small "processing" fees.',
      doInstead: 'Treat unsolicited prize or refund messages as scams unless confirmed inside an official account you already use.'
    },
    payment: {
      title: 'Small Upfront Fee Request',
      what: 'The sender asks for a tiny rupee amount such as Rs 15 or Rs 25 for redelivery, customs, or processing.',
      why: 'A small fee feels harmless, but the fake payment page captures your full card number, CVV, or UPI approval.',
      doInstead: 'Never pay unexpected small fees via links; check delivery or customs charges directly on the courier’s official site.'
    },
    greeting: {
      title: 'Generic Customer Greeting',
      what: 'The message opens with impersonal wording like "Dear customer" or "Dear user" instead of your real name.',
      why: 'Mass phishing blasts are sent to thousands of phone numbers at once without knowing who each recipient is.',
      doInstead: 'Notice generic greetings paired with urgent account claims, and confirm updates inside your real account.'
    },
    cta: {
      title: 'Pushy Call-To-Action',
      what: 'The text urges you to "click here", "tap the link", or "call now" to resolve an issue immediately.',
      why: 'Directive prompts guide victims straight into the attacker’s link or scam helpline before they check official channels.',
      doInstead: 'Skip the embedded link or phone number and look up the official contact method on your own.'
    },
    hinglish: {
      title: 'Hinglish Panic Phishing Cues',
      what: 'Uses urgent Hinglish phrases like "aapka account band", "turant", or "jaldi" to trigger fear.',
      why: 'Localized wording makes scam messages feel personal and familiar to Indian mobile users.',
      doInstead: 'Pause and check your official bank app or call the helpline number on the back of your debit card.'
    },
    trusted: {
      title: 'Verified Official Brand Domain',
      what: 'This link’s registered domain matches an official trusted domain in PhishLens’s verified brand list.',
      why: 'Checking the true registered domain confirms you are on the brand’s real site rather than an impersonator.',
      doInstead: 'Still verify the full message context—never share OTPs or credentials unless you initiated the action yourself.'
    }
  };

  var ns = root.PhishLens = root.PhishLens || {};
  ns.BRANDS = BRANDS;
  ns.LESSONS = LESSONS;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { BRANDS: BRANDS, LESSONS: LESSONS };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
