"""English texts of the passages that are keyed by an identifier rather than by their text."""

EN = {
    "footer.project": "PhishLens · SSA-CSA method · Master's thesis project “Development of a Method for Phishing "
                      "Detection Using URL Structure Analysis”",

    # analyzer
    "index.lead": "PhishLens decides from the <b>structure of the URL alone</b> — before the page is opened. "
                  "A hybrid machine-learning model (Segment-wise Structural Analysis + character n-grams) explains "
                  "every decision.",
    "gauge.phishing": "phishing<br>probability",
    "heat.subtitle": "which characters pushed the lexical model towards <span class=\"tag red\">phishing</span> or "
                     "<span class=\"tag green\">legitimate</span>",

    # message check
    "message.lead": "Paste the text of a suspicious e-mail, SMS or messenger message. PhishLens extracts every link "
                    "— including “defanged” ones such as <code>hxxps://site[.]com</code> — checks each of them and "
                    "highlights them in the text. Nothing is opened or sent anywhere.",
    "message.placeholder": "Dear customer,\n\nyour account will be blocked within 24 hours. Please confirm your "
                           "identity:\nhxxps://kaspi-kz[.]verify-id(dot)top/auth?id=88\n\nKaspi Support",
    "gauge.message": "highest risk<br>among links",
    "message.cues": "These words are a context hint only — the verdict is produced by the URL model. Urgency, threats "
                    "of blocking and “confirm your account” wording are the standard pressure pattern of phishing "
                    "messages.",
    "message.demo": "From: Kaspi Bank <no-reply@kaspi-secure.top>\nSubject: Your account has been temporarily "
                    "limited\n\nDear customer,\n\nWe detected unusual activity on your account. For your security, "
                    "access has been limited.\nPlease confirm your identity within 24 hours, otherwise your account "
                    "will be blocked:\n\nhxxps://kaspi-kz[.]verify-id(dot)top/auth?id=88342&email=user%40mail.ru\n\n"
                    "If you did not request this, visit www.kaspi.kz or call our support line.\nYou can also check "
                    "your bonuses here: https://halyk-bonus-2026.site/claim\n\nBest regards,\nKaspi Support Team",

    # batch
    "batch.lead": "Paste up to {n} URLs (one per line) or upload a <code>.txt</code>/<code>.csv</code> file (a column "
                  "named <code>url</code> is detected automatically). Results can be exported to CSV.",
    "batch.large": "Larger files are truncated to {n} URLs: this page renders every result in the browser and is meant "
                   "for interactive inspection. To scan a full validation set of hundreds of thousands of URLs, use "
                   "the command-line scanner, which streams the file, prints a summary and reports how many of the "
                   "URLs sit on domains that were never seen during training:",

    # robustness
    "robust.lead": "Enter a URL. PhishLens creates its <b>counterfactual variants</b>: the same address with a different "
                   "scheme (<code>http</code>/<code>https</code>), with or without <code>www.</code>, and — for a bare "
                   "host — with a generic path. None of these changes makes a site more or less malicious, so a sound "
                   "detector must return the same verdict for all of them.",
    "robust.baseline": "The proposed <b>SSA-CSA</b> model is compared with a conventional <b>baseline</b> (LightGBM on "
                       "classic lexical and segment features, trained on PhiUSIIL without CSA).",
    "robust.note": "Probabilities are phishing probabilities; decision threshold {t}. The share of such flips over a "
                   "whole test set is the <b>Counterfactual Flip Rate (CFR)</b> reported on the Experiments page.",

    # history
    "history.lead": "The latest checks performed on this computer (stored locally in <code>data/history.sqlite3</code>).",
    "history.trusted.lead": "Domains you marked with <b>This is not phishing</b> in the analyzer or in the browser "
                            "extension. Their links are no longer flagged; the model's probability is still computed "
                            "and shown. Every mark is also logged with the model's score at that moment, as labelled "
                            "material for the next retraining.",
    "history.trusted.empty": "No sites yet. Press <b>This is not phishing</b> on a phishing verdict, in the "
                             "<a href=\"/\">Analyzer</a> or on a mark of the browser extension.",
    "source.web": "web interface",
    "source.extension": "browser extension",
    "source.api": "API",
    "history.empty": "No checks yet. Try the <a href=\"/\">Analyzer</a>.",
    "mode.single": "single",
    "mode.batch": "batch",
    "mode.message": "message",

    # demo
    "demo.lead": "A prepared scenario for the thesis defence: every step shows one property of the method and takes a "
                 "few seconds. Press <b>Run</b> on a card; the result appears inside the card, and “open in analyzer” "
                 "shows the full explanation. The grey text under each title is the speaker note — what to say while "
                 "the result is on screen.",
    "demo.s1.t": "1 · A normal, legitimate deep link",
    "demo.s1.say": "Start with something ordinary. The model works on the URL string only and returns a low "
                   "probability. Note the segmentation: subdomain <b>en</b>, registered domain <b>wikipedia.org</b> — "
                   "this is what the whole method is built on.",
    "demo.s2.t": "2 · The classic subdomain trick",
    "demo.s2.say": "The victim sees “paypal.com” at the beginning and trusts the link. The Public Suffix List says the "
                   "real owner is <b>support-center.xyz</b>, and the Brand-Position Incongruence feature fires: a brand "
                   "token outside the domain that owns it.",
    "demo.s3.t": "3 · Typosquatting of a local bank",
    "demo.s3.say": "One character away from kaspi.kz. The BPI group measures the edit distance to a list of frequently "
                   "impersonated brands, including Kazakhstani ones, so a domain that is “almost” a brand is flagged.",
    "demo.s4.t": "4 · A homoglyph / IDN attack",
    "demo.s4.say": "In the browser this domain looks exactly like paypal.com — it contains a Cyrillic character. "
                   "PhishLens decodes punycode, maps look-alike characters to ASCII and recognises the imitated brand.",
    "demo.s5.t": "5 · Phishing on a free hosting platform",
    "demo.s5.say": "No typo here at all: the attacker simply registered a subdomain on a legitimate platform. The "
                   "private section of the Public Suffix List tells us the controlled part is "
                   "<b>microsoft-365-authentication</b>, and the naturalness model plus the lure vocabulary do the rest.",
    "demo.s6.t": "6 · Scientific novelty: robustness to shortcuts",
    "demo.s6.say": "The key experiment. The same URL with http instead of https, with or without www — nothing that "
                   "changes whether a site is malicious. The baseline model, trained on a public dataset in the usual "
                   "way, flips its verdict; the model trained with Counterfactual Structural Augmentation does not. "
                   "This is what the Counterfactual Flip Rate metric measures.",
    "demo.robust.note": "Verdict changes across the variants of the same address: baseline {b}, proposed {p}.",
    "demo.robust.disagree": "The two models also disagree: the conventional baseline calls this legitimate page phishing.",
    "demo.robust.stats": "Over the whole PhiUSIIL test set the baseline flips its decision for 70 % of URLs when only the "
                         "scheme is changed and 69 % when the <code>www.</code> prefix is removed; for SSA-CSA these "
                         "rates are 0.3 % and 1.7 %.",

    # method
    "method.lead": "<b>S</b>egment-wise <b>S</b>tructural <b>A</b>nalysis with <b>C</b>ounterfactual <b>S</b>tructural "
                   "<b>A</b>ugmentation — a phishing-detection method that uses only the text of the URL. It needs no "
                   "page download, no DNS/WHOIS lookup and no third-party blacklist, so it works offline, in about a "
                   "millisecond, and <i>before</i> the victim opens the link.",
    "method.bpi.body": "Most URL phishing is impersonation. A brand name is <i>congruent</i> only when it occurs in the "
                       "registered domain the brand actually owns (resolved with the Public Suffix List, including the "
                       "private section of shared platforms). BPI measures <b>where</b> a brand token appears relative "
                       "to the true owner of the URL: combosquatting (<code>paypal-secure.com</code>), typosquatting "
                       "(<code>kaspl.kz</code>, edit distance 1), homoglyphs (<code>paypa1.com</code>, Cyrillic "
                       "<code>раураl</code>), brand in subdomain (<code>paypal.com.evil.xyz</code>), path or query of a "
                       "foreign domain. The weighted score is",
    "method.snm.body1": "Two character-trigram Markov models are learned <b>only from legitimate URLs</b> — one for host "
                        "labels, one for path+query. Each segment of a new URL receives its mean surprise (negative "
                        "log-likelihood per character) and its peak surprise over a 6-character sliding window:",
    "method.snm.body2": "Machine-generated subdomains of phishing kits (<code>caseid1008934573489.firebaseapp.com</code>) "
                        "and random tokens score high, while natural words score low. The model is <b>cross-fitted</b>: "
                        "every training URL is scored by an SNM that has not seen it, which prevents target leakage.",
    "method.csa.body": "We show that public datasets contain <b>shortcuts</b>: in PhiUSIIL every legitimate URL is an "
                       "HTTPS home page with <code>www.</code>, so a classifier learns “has a path ⇒ phishing” and "
                       "reaches ≈99.7 % in-dataset accuracy while flagging almost every real legitimate deep link. CSA "
                       "replaces every training URL by two label-preserving <i>counterfactual draws</i> in which only "
                       "non-causal attributes are re-sampled at random, independently of the label and of each other: "
                       "scheme (http/https), <code>www.</code> prefix, and — for a bare host — a realistic generic path "
                       "(with probability 0.5). In the augmented set these attributes are statistically independent of "
                       "the label, so the model is forced to rely on causal evidence (domain, brand position, "
                       "randomness, lure vocabulary). The same procedure applied unchanged to a character-level neural "
                       "network cuts its flip rate from 37 % to 5 % (experiment E11), so it is not tied to these features.",
    "method.cfr.body": "Accuracy on a test split drawn from the same biased corpus cannot reveal shortcut learning. We "
                       "therefore evaluate every model on counterfactual twins of the test URLs (scheme flipped, "
                       "<code>www.</code> toggled, a generic path added to a bare host — drawn from a <b>held-out "
                       "vocabulary never used during augmentation</b>, so the test cannot be passed by memorising "
                       "templates) and report the share of decisions that flip:",
    "method.stack.body": "The structural view (80 interpretable features, LightGBM) and the lexical view (hashed "
                         "character n-grams, logistic regression) make different errors; a logistic meta-learner trained "
                         "on out-of-fold predictions combines them (current weights: structural <b>{s}</b>, lexical "
                         "<b>{l}</b>). Every decision is explained by exact TreeSHAP contributions and a per-character "
                         "evidence map.",
    "method.reputation": "<b>Optional reputation layer (deployment only).</b> A URL-only model inherits the composition "
                         "of its training feeds, so a few very popular legitimate pages can receive high scores. The web "
                         "application can therefore apply an allow-list of well-established domains (the top 50,000 "
                         "ranked domains and the regional .kz, .uz, .by, .ua, .pl and .ru domains of the top 200,000). A "
                         "URL is trusted only if its host has fewer than three records in the phishing feeds (so "
                         "<code>docs.google.com</code>, <code>sites.google.com</code> etc. are never trusted) and it has "
                         "no '@' or embedded URL. The layer never raises a score; the ML probability is always shown, and "
                         "all reported ML metrics exclude this layer (row “R” is reported separately).",

    # research
    "research.lead": "Six public data sources (2016–2026) are merged into one corpus. Every split is <b>grouped by "
                     "registered domain</b>: no domain that occurs in training occurs in testing. Besides the usual "
                     "metrics, every model is tested on counterfactual twins of the test URLs; the <b>Counterfactual "
                     "Flip Rate (CFR)</b> measures reliance on non-causal shortcuts.",
    "research.table_note": "Test set: {n} URLs ({p} % phishing). Values in %, except ROC-AUC. B = baselines, P = "
                           "proposed, A = ablations of the proposed method, R = proposed model + optional reputation "
                           "layer (deployment option, not part of the ML method).",
    "research.e1": "Train and test on PhiUSIIL (disjoint domains). All conventional models reach ≈99.7 % — but they "
                   "obtain it from a dataset artefact: every legitimate URL of PhiUSIIL is an HTTPS home page with "
                   "<code>www.</code>. Changing only the scheme flips ≈70 % of their decisions and removing the "
                   "<code>www.</code> prefix flips ≈69 %; their accuracy on the counterfactual twins drops to ≈43 %, "
                   "i.e. below random. SSA-CSA cannot use these cues: its honest accuracy on PhiUSIIL is 90.6 %, and "
                   "CFR<sub>scheme</sub> / CFR<sub>www</sub> fall to 0.3 % / 1.7 %. The residual CFR<sub>path</sub> "
                   "shows the limit of augmentation alone — PhiUSIIL contains no legitimate URL with a path. That gap "
                   "is closed by the unified corpus (E3, E4).",
    "research.importance": "Without CSA the model is dominated by <code>is_https</code> and the <code>www</code> prefix. "
                           "With CSA, importance moves to domain naturalness, hosting platform, TLD and brand position.",
    "research.e2": "A stress test: PhiUSIIL contains no legitimate URL with a path, while the external legitimate sources "
                   "consist of deep links. No model trained on PhiUSIIL alone generalises (high FPR) — a single public "
                   "dataset is insufficient, which motivates the unified corpus used in E3/E4. SSA-CSA has the highest "
                   "ROC-AUC among structural models.",
    "research.e3": "Train on all six sources, test on held-out domains of all sources. This model powers the Analyzer. "
                   "The model trained without CSA (A1) is 2.6 points more accurate <i>on this test distribution</i> — "
                   "because the test set inherits the same shortcut as the training set — but 42.5 % of its decisions "
                   "flip under a purely cosmetic change of the URL (CFR 7.7 % for SSA-CSA), and on unseen sources (E4), "
                   "under distribution shift (E2) and under temporal shift (E5) the proposed model is ahead.",
    "research.e4": "ISCX-URL-2016 benign and PhishTank-2020 are removed from training entirely and used only for testing.",
    "research.brand": "{n} test URLs mention or imitate a brand on a domain the brand does not own ({p} % phishing). "
                      "This is where the BPI feature group matters most.",
    "research.e5": "All phishing of 2026 is withheld from training; the model sees only older campaigns and is tested on "
                   "the new ones. The proposed method keeps 87.4 % recall against 74.8 % for the baseline, which sets a "
                   "practical retraining period of one to two quarters.",
    "research.e6": "Bootstrap 95 % intervals (1,000 resamples) and McNemar tests on the E3 test set. The baseline's "
                   "0.21-point advantage in accuracy is statistically significant — and it is paid for with a flip "
                   "rate six times higher.",
    "research.e7": "The probabilities are well calibrated without any post-processing: Brier score {b}, expected "
                   "calibration error {e}. Operating points for lower false-positive rates were chosen on validation "
                   "domains.",
    "research.e8": "How many counterfactual draws per training URL are needed? One already removes the dependence on "
                   "non-causal attributes (CFR 40 % → 7.5 %); more draws change neither quality nor robustness.",
    "research.e9": "Seven label-preserving transformations applied to 40,000 phishing URLs. The actions that cost the "
                   "attacker nothing (scheme, www, a path) change the recall of SSA-CSA by less than one point; the "
                   "baseline loses 6.5 points to the HTTPS switch alone. Evasion requires abandoning brand imitation, "
                   "lure words and cheap domains at once.",
    "research.e10": "300 false positives and 300 false negatives classified by cause. 95 % of the misses are bare hosts "
                    "with ordinary, brand-free names — the intrinsic limit of URL-only analysis.",
    "research.e11": "A URLNet-style character-level convolutional network trained end-to-end on the same split. "
                    "Without augmentation it is the most accurate model of the study, yet it reverses 37 % of its "
                    "decisions under the same interventions: learning the representation does not escape the shortcut. "
                    "The unchanged CSA procedure cuts its flip rate to 5 %.",
    "research.e12": "The augmented network is added as a third view next to the structural and n-gram views. The "
                    "blending weights are fitted on one half of the test split ({a} URLs) and every model is evaluated "
                    "on the other, domain-disjoint half ({b} URLs). The hybrid built with the network trained "
                    "<i>without</i> CSA isolates the contribution of the augmentation to the third view.",
    "research.e13": "Phishing collected after training: {src}, downloaded {date}. Of {u} unique URLs, {seen} lie on "
                    "domains that already occurred in training and are excluded; the {n} remaining URLs are genuinely "
                    "new. A phishing-only feed measures detection; false positives are measured by E3–E7.",

    # integration
    "integrate.lead": "The method is reachable from other software through a small REST API, and from the browser "
                      "through an extension that uses it. Both run entirely on this machine: the server listens on the "
                      "loopback interface only and the detector performs no outbound request of its own.",
    "integrate.ext": "Marks dangerous links directly on the page before they are clicked, and lists the suspicious ones "
                     "in the toolbar popup. It talks to this server and to nothing else.",
    "integrate.step1": "Unpack the archive into a folder you will keep.",
    "integrate.step2": "Open <code>chrome://extensions</code> and switch on <b>Developer mode</b>.",
    "integrate.step3": "Press <b>Load unpacked</b> and select that folder.",
    "integrate.step4": "Keep this application running; the extension checks links against it.",
    "integrate.browsers": "Works in Chrome, Edge, Opera and other Chromium browsers. In Firefox the same files load "
                          "through <code>about:debugging</code> as a temporary add-on.",
    "integrate.api": "Version 1, stateless, JSON in and JSON out. The machine-readable description is at "
                     "<a href=\"/api/v1/openapi.json\">/api/v1/openapi.json</a>. The API always answers in English, "
                     "whatever the interface language, so integrations do not depend on it.",
    "integrate.defang": "Defanged forms such as <code>hxxp://</code> and <code>[.]</code> are recognised, which is what "
                        "makes the endpoint usable directly on quarantined mail.",
    "integrate.fits": "At roughly one millisecond per URL and with no network access, the API is intended to sit at the "
                      "point where a link first appears: a mail gateway filter ahead of delivery, a browser extension "
                      "ahead of the click, or a SIEM enrichment step. Every verdict carries a calibrated probability, so "
                      "an organisation can choose its own operating point — the thesis reports a threshold of 0.653 for "
                      "a false positive rate of 1.2 % and 0.814 for 0.6 %.",
    # ---------------------------------------------------------------- QR codes
    'qr.lead': 'Quishing hides the phishing link inside a picture: a sticker on a parking meter, a "pay here" poster, an e-mail with no clickable link at all. Upload a photo or a screenshot, paste it with Ctrl+V or point the camera at the code: every QR code in the image is decoded <b>on this computer</b> and each link it carries is judged by the same SSA-CSA model. Nothing is opened and nothing is sent anywhere.',
    'qr.kind.url': 'Link',
    'qr.kind.wifi': 'Wi-Fi network',
    'qr.kind.otpauth': 'Two-factor authentication secret',
    'qr.kind.crypto': 'Cryptocurrency payment',
    'qr.kind.email': 'E-mail address',
    'qr.kind.phone': 'Phone call',
    'qr.kind.sms': 'Text message',
    'qr.kind.contact': 'Contact card',
    'qr.kind.geo': 'Location',
    'qr.kind.text': 'Text',
    'qr.note.shortener': 'Short link: the real destination is hidden until you open it. Legitimate payment and parking codes rarely use shorteners.',
    'qr.note.not_https': 'The link is not encrypted (http://): whatever you type on that page can be read on the way.',
    'qr.note.wifi': 'Scanning joins a Wi-Fi network chosen by whoever printed the code; its owner can see and alter your traffic.',
    'qr.note.wifi_open': 'The network has no password: anyone nearby can create one with the same name.',
    'qr.note.otpauth': 'This code adds a two-factor login secret to an authenticator app. No bank or service asks you to scan one from a message or a poster: whoever made it will receive your confirmation codes.',
    'qr.note.crypto': 'A cryptocurrency payment request: such payments cannot be cancelled or disputed.',
    'qr.note.sms': 'Scanning prepares a text message; check the number, premium-rate numbers charge for every message.',
    'qr.note.tel': 'Scanning prepares a phone call; check the number before calling.',
    # ---------------------------------------------------------------- whole e-mail
    'eml.howto': 'Gmail: open the message → ⋮ → <b>Download message</b>. Outlook: <b>File → Save as</b> (Outlook Message Format is not supported; choose .eml where offered, or drag the message from the new Outlook). Thunderbird and Apple Mail: <b>Save as</b> / drag the message to the desktop. The file is analysed on this computer and is not stored.',
    'eml.overall.dangerous': 'Dangerous message',
    'eml.overall.suspicious': 'Suspicious message',
    'eml.overall.clean': 'No signs of phishing found',
    'eml.f.sender_domain_phishing': "The sender's domain {domain} itself looks like phishing to the model ({p}%).",
    'eml.f.display_name_brand': 'The sender calls itself {name}, but the address is on {domain}, which does not belong to {brand}.',
    'eml.f.reply_to_differs': "Answers to this message go to {reply}, not to the sender's domain {sender}.",
    'eml.f.return_path_differs': 'Undelivered mail returns to {rp}, a different domain from the sender {sender} (common for mailing services, suspicious otherwise).',
    'eml.f.auth_fail': "The receiving server recorded a failed check: {checks}. The sender's address is probably forged.",
    'eml.f.auth_missing': 'The message carries no SPF/DKIM/DMARC results (typical of a file saved from some clients); the sender cannot be confirmed.',
    'eml.f.auth_pass': "SPF, DKIM and DMARC passed: the message really comes from the sender's domain (which says nothing about whether that domain is honest).",
    'eml.f.link_mismatch': 'A link shows {shown} but leads to {real}.',
    'eml.f.phishing_links': '{n} of {total} links are classified as high-risk phishing.',
    'eml.f.elevated_links': '{n} of {total} links carry an elevated risk.',
    'eml.f.links_ok': 'All {total} links are classified as legitimate.',
    'eml.f.qr_phishing': 'A picture in the message ({image}) contains a QR code that leads to a phishing link.',
    'eml.f.qr_otpauth': 'A picture in the message ({image}) contains a two-factor authentication secret: no service asks you to scan one from an e-mail.',
    'eml.f.qr_crypto': 'A picture in the message ({image}) contains a cryptocurrency payment request.',
    'eml.f.att_executable': '{name} is a program or script: opening it runs code on the computer.',
    'eml.f.att_macro': '{name} is an Office document with macros.',
    'eml.f.att_html': '{name} is a web page: attached pages are a common way to deliver a fake login form.',
    'eml.f.att_archive': '{name} is an archive: its contents cannot be checked without unpacking.',
    'eml.f.att_double_ext': '{name} has a double extension: the familiar first one hides the real file type.',
    'eml.f.att_rtlo': '{name} contains a hidden text-direction character that disguises the real extension.',
    'eml.f.pressure': 'Urgency and pressure wording: {words}.',
    'eml.f.remote_images': '{n} remote image(s): opening the message in a mail client may tell the sender that you read it.',
    'mode.qr': 'QR code',
    'mode.eml': 'e-mail file',
    'mode.qr-api': 'QR code (API)',
    'mode.eml-api': 'e-mail file (API)',
    'history.charts.lead': 'Built from the checks stored on this computer. Hover a bar for the exact numbers.',
    # ---------------------------------------------------------------- model page
    'Model': 'Model',
    'model.lead': 'The detector is a machine-learning model: LightGBM on 80 structural features and a logistic regression on character n-grams, combined by a meta-learner. Phishing changes every week, so the model can be <b>retrained on fresh phishing</b> from a dated feed. Every retrained candidate is compared with the active model on phishing it has never seen and on legitimate links, and it replaces the active model only if it is not worse. Training runs on this computer; nothing is sent anywhere.',
    'Active model': 'Active model',
    'Trained': 'Trained',
    'Training URLs (before augmentation)': 'Training URLs (before augmentation)',
    'Phishing data up to': 'Phishing data up to',
    'model.pinned': 'The model is fixed by the PHISHLENS_MODEL environment variable, so retraining from this page is disabled.',
    'Fresh phishing feed': 'Fresh phishing feed',
    'model.feed.lead': 'Phishing URLs with the date they were first seen: the history of the public OpenPhish feed (republished twice a day since October 2024) and files you put into <code>data/fresh/</code>. Updating needs internet access; the history is downloaded with git if it is installed, otherwise the current 300 URLs are added.',
    'dated URLs in the store': 'dated URLs in the store',
    'newest entry (UTC)': 'newest entry (UTC)',
    'Update the feed': 'Update the feed',
    'Retrain on fresh phishing': 'Retrain on fresh phishing',
    'model.train.lead': 'Adds the phishing of the last 12 months (except the last 10 days) to the corpus, at most two URLs per domain, trains a candidate with the same code and configuration, and checks it on the phishing of the last 7 days, which was not used for training. Takes about half an hour; the analyzer keeps working meanwhile.',
    'Start retraining': 'Start retraining',
    'Return to {m}': 'Return to {m}',
    'Progress': 'Progress',
    'Last retraining': 'Last retraining',
    'accepted': 'accepted',
    'rejected': 'rejected',
    'model.report.lead': 'Phishing first seen before {cut} was added to training; the candidate is checked on phishing first seen from {from} onwards, which neither model was trained on, and on the test split of the corpus. Compared with the model {cur}.',
    'Measure': 'Measure',
    'Change, pp': 'Change, pp',
    'Check': 'Check',
    'Fresh phishing detected': 'Fresh phishing detected',
    '… on domains never seen in training': '… on domains never seen in training',
    'Test split: accuracy': 'Test split: accuracy',
    'Test split: phishing detected': 'Test split: phishing detected',
    'Test split: false positives': 'Test split: false positives',
    'Counterfactual Flip Rate': 'Counterfactual Flip Rate',
    'False alarms on links from real pages': 'False alarms on links from real pages',
    'model.gate': 'The candidate is accepted if it detects no less fresh phishing (tolerance 0.5 pp), raises the false-positive rate by at most 0.5 pp and the false alarms on real pages by at most 1 pp, and keeps its robustness (CFR up by at most 2 pp). The same limits apply against the model that was active before the first update, so that small steps cannot add up over many updates. An accepted model becomes active at once; the previous one is kept and can be restored with one click.',
    'Earlier updates': 'Earlier updates',
    'Date': 'Date',
    'Fresh phishing': 'Fresh phishing',
    'False positives': 'False positives',
    'running · {t}': 'running · {t}',
    'finished': 'finished',
    'stopped with an error': 'stopped with an error',
    'model.confirm': 'Start retraining? It takes about half an hour and uses the processor heavily.',
    "api.verdicts": "\"verdict\" is \"Phishing\", \"Legitimate\" or \"Uncertain\". \"Uncertain\" (risk_key \"caution\") is a medium score on a shared hosting platform (github.io, vercel.app, blogspot.com ...) for an address without brand evidence: there the URL alone cannot tell a personal project from a phishing page. High-risk addresses on these platforms are still reported as \"Phishing\". The decision threshold and this policy are set in models/settings.json.",
    # ---------------------------------------------------------------- new layout (sidebar, theme)
    "nav.check": "Check",
    "nav.research": "Research",
    "nav.system": "System",
    "Sections": "Sections",
    "Switch light / dark theme": "Switch light / dark theme",
    # ---------------------------------------------------------------- analyzer start page, sidebar status
    "step.parse.t": "Address parsing",
    "step.parse.d": "The URL is split into scheme, subdomains, registered domain, public suffix from the PSL, path and query.",
    "step.models.t": "Two models",
    "step.models.d": "LightGBM scores 80 structural features, a logistic regression reads character n-grams, and a meta-learner combines both scores.",
    "step.alarms.t": "False-alarm control",
    "step.alarms.d": "A domain reputation layer and a separate rule for shared hosting platforms reduce false alarms on well-known sites.",
}
