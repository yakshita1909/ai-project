# Presenter Script (Total Time: ~8.5 to 9 Minutes)

**Presentation:** [Email_Threat_Platform_Simple_Presentation.pptx](file:///c:/project/docs/presentation_simple/Email_Threat_Platform_Simple_Presentation.pptx)  
**Tip:** Speak calmly at ~130 words per minute. Every slide takes about **45 to 55 seconds**.

---

## Slide 1 — Title Slide (~40 seconds)
- **Point at:** The project title, then the plain subtitle and team box.
- **What to say:**
  > `[Click 1]` Good morning teachers. Our project checks suspicious emails with three AI checkers and keeps safe proof. Suppose someone sends a fake bank KYC message to steal your password. Our tool inspects that email safely without opening any link.  
  > `[Click 2]` We built this project at Lovely Professional University under our guide Alan Alexander. Today I will explain how it works, show real screens, and share honest test limits.
- **If someone asks:** *Can I run it without cloud keys?* Yes, it runs completely offline on a laptop by default.

---

## Slide 2 — The Problem (~45 seconds)
- **Point at:** The three cards (`1. Looks Real`, `2. No Reason Given`, `3. Proof Needed`).
- **What to say:**
  > `[Click 1]` Today scam emails look just like real messages from your bank or college. A user easily gets fooled by a fake bank KYC SMS or email.  
  > `[Click 2]` Second, most basic filters only say "Spam" or "Safe" with zero clear reason.  
  > `[Click 3]` Third, security teams need saved proof. Simple shabdon mein, hume sirf haan ya na nahi, pakka saboot chahiye hota hai.
- **If someone asks:** *Why not use one big AI model?* One model makes blind errors, and it cannot show clean forensic rules.

---

## Slide 3 — Our Idea (~45 seconds)
- **Point at:** Left-to-right steps `Upload -> Check -> Decide` and the gold bottom line.
- **What to say:**
  > `[Click 1]` Our idea is simple. One suspicious email goes through three AI checkers and leaves clear proof.  
  > `[Click 2]` First, you upload or paste one suspicious email.  
  > `[Click 3]` Next, three different AI checkers inspect the message safely. Here, an agent means an AI checker that looks at the email.  
  > `[Click 4]` Finally, you get one clear verdict, supporting evidence, and honest warnings if anything was skipped.
- **If someone asks:** *How fast does this run offline?* On a laptop with GPU, offline checks take about 0.19 seconds per short email.

---

## Slide 4 — How It Works (~55 seconds)
- **Point at:** Each of the 6 boxes from left (`Upload`) to right (`Saved record`), then bottom plain box.
- **What to say:**
  > `[Click 1]` First, the user uploads the email file or pastes text.  
  > `[Click 2]` Second, safe code reads the message headers and strips clickable links. Checking SPF and DKIM is like checking a courier boy's ID and parcel seal.  
  > `[Click 3]` Third, all three agents check the email on their own.  
  > `[Click 4]` Fourth, they share short findings only, never the raw email text.  
  > `[Click 5]` Fifth, ten fixed rules make the final consensus decision.  
  > `[Click 6]` Sixth, we save the full report in a locked record.  
  > `[Click 7]` Remember: agent means checker, and consensus means their combined rule decision.
- **If someone asks:** *Why not share raw email text in round two?* Not sharing raw email stops hidden tricks from fooling checkers twice.

---

## Slide 5 — Meet the Three AI Checkers (~55 seconds)
- **Point at:** Card 1 (`ML`), Card 2 (`Gemini`), Card 3 (`Laya`), then the bottom blue bar.
- **What to say:**
  > `[Click 1]` Checker one is classic ML using word counts. We retrained it on 2000–2008 emails. It runs very fast, under one millisecond, on this laptop. Its weak spot is missing brand-new scam words.  
  > `[Click 2]` Checker two is Google Gemini AI. It is off by default because it sends redacted text outside. It is pretrained, not retrained by us.  
  > `[Click 3]` Checker three is Laya, running locally. We retrained its top layer on 2000–2008 emails. It reads context well, though it raises some extra false alarms.  
  > `[Click 4]` In simple words, Laya answers a fixed yes/no form, not free chat.
- **If someone asks:** *Does Gemini work without internet?* No, Gemini stays off offline, and the app safely warns you with a Partial banner.

---

## Slide 6 — How They Decide Together (~55 seconds)
- **Point at:** Round 1 -> Round 2 -> 10 Rules bar, then the five colored result pills.
- **What to say:**
  > `[Click 1]` In round one, each checker gives its view alone. In round two, they only see each other's findings, not the raw email. Then ten fixed rules pick the final answer.  
  > `[Click 2]` Think of a panel of three doctors comparing lab notes. If one doctor is absent, the board never hides it. We always show when one checker was offline.  
  > `[Click 3]` The system picks one of five outcomes: Phishing, Spam, Suspicious, No threat indicators found, or Needs review.  
  > `[Click 4]` Needs review simply means we are not sure, so ask a human.
- **If someone asks:** *Do you average their scores?* Never. Clear rules like prompt-injection detection take strict priority over noisy scores.

---

## Slide 7 — Safety and Proof (~50 seconds)
- **Point at:** Top-left (`Safe Links`), top-right (`Safe Text`), bottom-left (`Locked Proof`), bottom-right (`Network Guess`).
- **What to say:**
  > `[Click 1]` Safety rule one: links never open. We turn web links into defanged links so nobody clicks malware by mistake.  
  > `[Click 2]` Safety rule two: email text is treated as data, never as orders. If a fake bank KYC message hides orders like "ignore rules", we flag it.  
  > `[Click 3]` Safety rule three: every record gets a SHA-256 hash fingerprint in an append-only diary. Any manual database edit breaks the hash and raises an alert.  
  > `[Click 4]` Safety rule four: network location only guesses the server area, never a person's home. Private network addresses stay blocked.
- **If someone asks:** *Is this hash proof valid in court?* No. It checks technical tampering locally, not legal court custody.

---

## Slide 8 — The App in Action (~55 seconds)
- **Point at:** Screens 1 through 5 in order (`Upload -> Placeholder -> Result -> Checkers -> Evidence`).
- **What to say:**
  > All five screens here use synthetic demo emails on `example.com` — zero real inbox data.  
  > `[Click 1]` First screen: the analyst pastes or drops a `.eml` email file.  
  > `[Click 2]` Second slot is an honest placeholder. Our backend has a progress endpoint, while the UI runs directly in 0.2 seconds offline.  
  > `[Click 3]` Third screen shows the Phishing verdict and the amber Partial warning because Gemini is off.  
  > `[Click 4]` Fourth screen shows all three agent cards side by side with their notes.  
  > `[Click 5]` Fifth screen shows parsed evidence like defanged links and the Export JSON button.
- **If someone asks:** *Why did the UI show 90% confidence with Partial warning?* Because both local checkers agreed, while the amber banner warns Gemini was offline.

---

## Slide 9 — How Well Does It Work (~55 seconds)
- **Point at:** Locked test explanation, three catch bars (`176 of 184`, `159 of 184`, `19 of 20`), small green test box, and bottom red caution box.
- **What to say:**
  > `[Click 1]` We tested on a locked test set of 918 emails that models never saw during learning. Here, recall 0.90 means 90 of 100 real scam emails were caught.  
  > `[Click 2]` Agent 1 caught 176 of 184 scams with 11 false alarms.  
  > `[Click 3]` Agent 3 Laya caught 159 of 184 scams, though it gave 87 false alarms.  
  > `[Click 4]` Pretrained Gemini caught 19 of 20 scams on a 100-email check only.  
  > `[Click 5]` All 189 offline software tests passed. In red, note our test data is from 2000–2008. Post-2021 scams and extra layer tuning are not yet evaluated, and ML caught 0 unseen Nazario scams alone.
- **If someone asks:** *Why keep Laya if ML got 176 of 184?* Because on unseen Nazario phishing, ML caught 0 while Laya still caught 55 of 184.

---

## Slide 10 — Limits, Next Steps & Thank You (~45 seconds)
- **Point at:** Red limits card, teal next steps card, conclusion strip, and navy Thank You card.
- **What to say:**
  > `[Click 1]` Let me be honest about three limits. Our datasets are old (2000–2008), post-2021 scams are not yet evaluated, and cheat-note regex checks skip attachment filenames.  
  > `[Click 2]` Next steps: we will run tests on newer PhishFuzzer scam emails, lower Laya's false alarms, and add filename checks plus cleaner login memory handling.  
  > `[Click 3]` In one line: our tool checks suspicious emails safely with three AI checkers and keeps clear proof.  
  > `[Click 4]` Thank you very much. I am happy to take any questions.
- **If someone asks:** *What is your biggest next milestone?* Running our saved PhishFuzzer loader once the post-2021 JSON files are added locally.
