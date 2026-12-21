# Viva notes

## Explain it in 30 seconds
SentinelAI watches three places attackers get in: websites, email and the network. AI models flag attacks, CVSS ranks them, and ALE shows what they cost. The crypto lab shows how the reports themselves are protected.

## Five-minute demo
1. **Dashboard:** run the simulation. Point out the caught count and any misses.
2. **Web firewall:** scan `1; DROP TABLE users`. The AI says safe and the signature rule catches it. This is defence in depth.
3. **Phishing:** use the first example and show which words drove the decision.
4. **Risk:** the $120,000 security team costs more than it saves. Backups win.
5. **Crypto lab:** compare the ECB and CBC pictures. Seal a report, change one character, and watch it get refused.

Scores can shift by a few points between runs on different library versions. Quote the numbers from your own notebook.

## Likely questions

**IDS or IPS?** An IDS alerts and an IPS blocks. We block at 90% confidence or on a signature match. Everything else goes to a person, because blocking a real customer has a cost too.

**Why logistic regression and not deep learning?** It trains in seconds, runs without a GPU and is easy to explain. It already scores above 99% on held-out text, so the weak point is the data, not the model size.

**Why is the network score lower?** The official NSL-KDD test set contains attack types that are not in the training set. That is deliberate. The model still catches 76% of those unseen attacks.

**Why does the phishing model do worse on a new source?** Each email collection has its own writing style and topics, and the model learns some of that. It catches 47% of the bad emails from a source it never saw. More varied and recent data is the fix.

**Precision or recall?** Precision: of the alerts raised, how many were real? Recall: of the real attacks, how many did we catch?

**Why is ECB unsafe?** Equal plaintext blocks become equal ciphertext blocks, so patterns show. CBC XORs each block with the previous ciphertext block, starting from a random IV.

**Why add an HMAC to CBC?** CBC hides data but does not detect changes. We encrypt first, then MAC, and check the MAC before decrypting.

**Why use RSA and AES together?** RSA is slow and limited to small messages. AES encrypts the report and RSA protects the AES key.

**What does Diffie-Hellman not protect against?** A man in the middle, because it does not prove who you are talking to. TLS adds signatures and certificates for that.

**Why scrypt and not MD5 for passwords?** scrypt is deliberately slow and memory-hungry, and the salt makes equal passwords look different.

**Work through ALE.** $200,000 asset x 25% exposure = $50,000 SLE. Two incidents a year = $100,000 ALE. A web firewall cuts it to 0.5 a year, or $25,000. It costs $15,000. Net value = 100,000 - 25,000 - 15,000 = $60,000 a year.

**Work through amplification.** 100 Mbps x 54 (DNS) = 5.4 Gbps, which is 540% of a 1 Gbps link.

**Why a DMZ?** Public servers are the most likely to be hacked. The inner firewall lets the web server reach only the database port, so an attacker cannot move freely.

**How do you prevent SQL injection for good?** Parameterised queries. A web firewall is an extra layer, not the fix.
