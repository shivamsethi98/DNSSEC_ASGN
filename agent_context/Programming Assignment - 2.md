### **Programming Assignment \- 2** **DNS and DNSSEC** 

**CS6903: Network Security, 2025-26**  
**Department of Computer Science and Engineering**  
**Indian Institute of Technology Hyderabad**

***Deadline: 22st April ‘26, Time : 11:59 PM***

### **Q1.** Build a reusable DNSSEC validation module that will be used in later questions.

### **Task**

Write a program that:

1. Takes:  
   * Domain name  
   * Record type (A, AAAA, etc.)  
2. Retrieves:  
   * Answer records  
   * DNSKEY  
   * RRSIG  
   * DS (from parent)  
3. Performs **DNSSEC validation**:  
   * Verify RRSIG using DNSKEY  
   * Verify DNSKEY using DS (chain step) 

### **Output**

Domain: example.com

Record: A

DNSSEC Validation: VALID

Steps:

* DNSKEY retrieved  
* RRSIG verified using ZSK  
* DS matched parent

### **Q2.** Build a resolver using your Q1 validation module.

### **Task**

Implement a recursive resolver that:

1. Starts from root  
2. Resolves:  
    Root → TLD → Authoritative  
     
3. At EACH step:  
   * Use your Q1 functions to:  
     * Validate DNSKEY  
     * Validate RRSIG  
     * Validate DS chain

**Note:** You must use the validation module created in question 1\.

### **Output**

Query: example.com

IP: 93.184.216.34

DNSSEC: VERIFIED

Path:

Root → .com → [example.com](http://example.com)

### **Q3.** Extend your resolver to handle non-existent domains/types securely.

### **Task**

Modify your resolver to:

1. Detect:  
   * Domain does not exist  
   * Record type does not exist  
2. Retrieve:  
   * NSEC / NSEC3  
   * RRSIG over NSEC/NSEC3  
3. Validate:  
   * Signature (reuse Q1)  
   * Coverage of query name 

### **Output**

Query: mail.example.com TXT

Result: DOES NOT EXIST

Proof: VALID (NSEC)

### **Q4.** Analyze real-world DNSSEC key lifecycle.

### **Task**

Using your resolver:

1. Retrieve:  
   * DNSKEY  
   * RRSIG  
   * DS  
2. Detect:  
   * Multiple keys  
   * Old/new coexistence  
   * DS mismatch 

### **Output**

Domain: example.com

Status: KSK Rollover in Progress

Observations:

\- Old \+ new KSK present

\- DS matches old only

### **Q5.** Demonstrate how DNSSEC detects tampering with DNS data and prevents acceptance of modified records.

### **Task Description**

In this task, you will intentionally modify DNS data and observe how a DNSSEC-validating resolver responds.

You are expected to use:

* Standard tools (e.g., dig)  
* Your **custom DNSSEC validator/resolver from previous questions**


### **Part A: Setup**

Set up a DNSSEC-enabled environment (e.g., [SEED lab](https://github.com/seed-labs/seed-labs/) or equivalent).

### **Part B: Tampering with Records**

Modify **one** of the following **without re-signing**:

* An **A record** (e.g., change the IP address), OR  
* An **RRSIG record** (e.g., corrupt the signature)

### **Part C: Query and Verification**

1. Query the modified record using:

dig @\<local\_dns\> \<domain\> \+dnssec

2. Perform the same query using your **custom resolver/validator**.

### **Part D: Analysis**

Answer the following:

1. What response is returned by the resolver?  
   * Is the response accepted or rejected (e.g., NOERROR, SERVFAIL)?  
2. What happens to the ad (Authenticated Data) flag?  
3. Does your custom validator accept or reject the response?  
4. Identify the exact step where validation fails:  
   * RRSIG verification  
   * DNSKEY mismatch  
   * Chain of trust failure (DS → DNSKEY)  
5. Explain why DNSSEC validation fails in this scenario.

### **Expected Output**

* Query results (before and after modification)  
* Output from your custom validator  
* Clear indication of:  
  * Validation result (VALID / INVALID)  
  * Failure point

Example:

Domain: example.edu

Record: A

DNSSEC Validation: INVALID

Failure Reason:

\- RRSIG verification failed for A record

\- Signature does not match DNSKEY

**References**

* [https://github.com/seed-labs/seed-labs/](https://github.com/seed-labs/seed-labs/)  
* [DNSSEC.pdf](https://drive.google.com/file/d/1_Ny5O2a6Z5g62PpD9UEzNfanQsjgdFEl/view?usp=sharing)

**Deliverables :**

**Submission Format:** 

* Submit a **tar-ball/zip** file of your assignment in Moodle named as your **roll\_number**(e.g.,**cs25mtech\*\*\*\*\*\*.tar.gz**) containing:  
  * Source Code with proper explanation.  
  * Output in the form of a report with a description  
  * A README file with the steps on how to execute the program, with a system description  
  * After the deadline for each day, 5% marks will be deducted.

***Note: Submission will only be accepted through Moodle. Submission via mail, chat, or any other means will not be entertained.***

*All the best. Looking forward to the submissions\!\!... PS: Start Early.*

**ANTI-PLAGIARISM STATEMENT 	        \[Include it in your PDF report\]** 

*We certify that this assignment/report is our own work, based on our personal study and/or research, and that we have acknowledged all material and sources used in its preparation, whether books, articles, packages, datasets, reports, lecture notes, or any other document, electronic or personal communication. We also certify that this assignment/report has not previously been submitted for assessment/project in any other course lab, except where specific permission has been granted from all course instructors involved, or at any other time in this course, and that we have not copied in part or whole or otherwise plagiarized the work of other students and/or persons. We pledge to uphold the principles of honesty and responsibility at CSE@IITH. In addition, we understand our responsibility to report honor violations by other students if we become aware of them.* 

***Names \<roll numbers\>:*** 

***Date:*** 

***Signature:** \<keep your initials here\>*

