# Engineering decisions

The reasons for single parts stand next to them in [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md). This page holds the decisions that shape
the whole, and what was rejected.

## In force

| Decision | Reason | What it costs |
|---|---|---|
| Each device checks, records and warns by itself | A server that is off, blocked or replaced must not make a device blind | Rules exist twice, in Python and in Kotlin |
| Everything stays on the owner's devices | The records say a lot about a person | No view from outside the home |
| Fixed rules decide, and the AI only explains | A rule can be tested and read. A model can be talked into things. | New kinds of attacks need new rules |
| No security score | A number hides which part is missing and suggests a certainty nobody has | The screens need more words |
| Changes come from a fixed list and wait for the password | A mistake or a stolen session must not change a computer | More clicks |
| Whatever talks to the internet is off at first | The owner should know who gets what | Setup by hand |
| No driver and no service with administrator rights | A flaw in such a part would open the whole computer | No data per program, no sign-ins without administrator |
| SQLite in one encrypted file | One person, one computer, nothing to look after | One server at a time |
| A dashboard of static files, served by the backend | No second server and no code from other places in the browser | A rebuild after each update |

## Rejected

| Idea | Why not |
|---|---|
| A driver that reads all traffic of the computer | Needs a paid signature from Microsoft and the deepest rights. Windows' own lists show who a program talks to. |
| Breaking open encrypted connections to read them | It weakens every connection of the computer. Where data goes is shown, not what it says. |
| Reading fingerprints or faces | Windows and Android do not give them out, and they must not be collected |
| Locking or erasing a phone from far away | Needs a server on the internet, and whoever took it over could erase the phone |
| Recording where the phone is | It would make a record of the owner's life. Google's Find Hub does this already. |
| Deleting or stopping programs by itself | One false alarm could break Windows. Defender does this with far more knowledge. |
| Decoys on the home network | Open doors that look weak can be used by a real attacker |
| Sending alerts by email or a messenger | Another company would learn of each finding |
| An own key to sign updates | It would lie in the same GitHub account it should protect against. GitHub's signature on each merge is checked instead. |
| Reading the Qube watch by guessing its language | No public description was found, and the guesses could break with each update |
| A watch over an email address in leaks | The service behind it costs money and would learn the address |
| All traffic of the phone through this app | It would have to carry every packet, cost battery and speed, and could cut the phone off. The questions for names show where it connects, only not by which app. |
| The light sensor as a sign of theft | A lamp that is switched on looks the same as a phone taken from a pocket. The proximity sensor tells it better. |
