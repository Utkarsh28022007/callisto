/**
 * PhishLens 20 Labelled Evaluation Samples
 * Exactly 10 phishing + 10 legitimate messages authored before engine tuning.
 */
(function (root) {
  'use strict';

  var SAMPLES = [
    // === 10 PHISHING SAMPLES ===
    {
      id: 'P01',
      title: 'HDFC KYC scam (.xyz + OTP)',
      category: 'Bank KYC',
      label: 'phishing',
      text: 'HDFC Bank Alert: Dear customer, your KYC is expiring within 24 hours. Complete verification immediately at https://hdfc-kyc-update.xyz/verify and enter your OTP to prevent account suspension.'
    },
    {
      id: 'P02',
      title: 'SBI subdomain impersonation',
      category: 'Subdomain trick',
      label: 'phishing',
      text: 'Dear user, your SBI net banking access has been suspended due to incomplete details. Verify immediately at https://sbi.co.in.verify-user.top/login to restore your account.'
    },
    {
      id: 'P03',
      title: 'Amazon typosquat delivery scam',
      category: 'Typosquat',
      label: 'phishing',
      text: 'Amazon Delivery Notice: Your parcel could not be delivered today. Confirm your delivery address here: https://amaz0n-delivery.com/track'
    },
    {
      id: 'P04',
      title: 'Bit.ly parcel-fee scam',
      category: 'Shortener + fee',
      label: 'phishing',
      text: 'Urgent parcel update: Your package is on hold due to an unpaid Rs 25 redelivery fee. Tap the link to pay immediately: https://bit.ly/4rT8pQv'
    },
    {
      id: 'P05',
      title: 'India Post redelivery on .top',
      category: 'Postal scam',
      label: 'phishing',
      text: 'India Post: Your Speed Post parcel #IN88421 is awaiting redelivery. Pay Rs 15 handling charge within 24 hours at https://indiapost-redelivery.top/pay'
    },
    {
      id: 'P06',
      title: 'Fake university scholarship (.click)',
      category: 'Campus lure',
      label: 'phishing',
      text: 'Congratulations! Your University Student Aid Cell selected you for a Rs 18,000 merit scholarship prize. Claim now before it expires today: https://youruni-scholarship.click/claim'
    },
    {
      id: 'P07',
      title: 'Prize scam with IP:port URL',
      category: 'IP + port',
      label: 'phishing',
      text: 'Congratulations! You have won a lucky draw cashback gift of Rs 25,000! Click here to claim your prize now: http://198.51.100.42:8080/winner/claim'
    },
    {
      id: 'P08',
      title: 'Paytm homoglyph look-alike (paytrn)',
      category: 'Look-alike',
      label: 'phishing',
      text: 'Paytm Security Alert: Your wallet KYC has expired and your account will be blocked tonight. Update urgently at https://paytrn.com/kyc'
    },
    {
      id: 'P09',
      title: 'HARD: Polite invoice on clean domain',
      category: 'Hard / subtle',
      label: 'phishing',
      text: 'Hello, please find the updated vendor invoice #INV-4092 ready for your review. You can download the statement at https://billing-portal-docs.com/invoices/4092. Best regards, Accounts Payable.'
    },
    {
      id: 'P10',
      title: 'HARD: Electricity cut call scam (no link)',
      category: 'Hard / vishing',
      label: 'phishing',
      text: 'Dear consumer, your electricity power will be cut tonight at 10 PM because your previous bill did not update. Call now on 9876501234 to speak with our billing desk.'
    },

    // === 10 LEGITIMATE SAMPLES ===
    {
      id: 'L01',
      title: 'Genuine bank debit alert',
      category: 'Bank alert',
      label: 'legit',
      text: 'HDFC Bank: Rs 1,450.00 debited from A/c **4821 on 03-12-26 via UPI to Swiggy. Avl Bal: Rs 34,210.50. Not you? Call 1800-202-6161.'
    },
    {
      id: 'L02',
      title: 'Genuine OTP SMS with safety notice',
      category: 'Real OTP',
      label: 'legit',
      text: '849201 is your OTP for a transaction of Rs 2,199 at Amazon India. Valid for 10 minutes. Do not share this OTP with anyone, including bank staff.'
    },
    {
      id: 'L03',
      title: 'TRICKY: Real urgent KYC branch reminder',
      category: 'Tricky legit',
      label: 'legit',
      text: 'SBI Alert: Urgent - your account KYC is due within 24 hours as per RBI guidelines. Please visit your nearest SBI branch immediately with your Aadhaar and PAN to complete KYC.'
    },
    {
      id: 'L04',
      title: 'Real Amazon.in tracking link',
      category: 'Trusted tracking',
      label: 'legit',
      text: 'Your Amazon.in order #408-9182736-1122334 has shipped. Track your package anytime at https://www.amazon.in/gp/your-account/order-details'
    },
    {
      id: 'L05',
      title: 'Friend sharing a casual bit.ly link',
      category: 'Casual shortener',
      label: 'legit',
      text: 'Hey! Here are the photos and notes from yesterday\'s hackathon meetup: https://bit.ly/3festPics26 let me know if you can open the album.'
    },
    {
      id: 'L06',
      title: 'University announcement on .ac.in',
      category: 'Trusted campus',
      label: 'legit',
      text: 'Your University Examination Office: The Spring 2026 semester timetable is now posted. View the schedule at https://www.youruni.ac.in/exams/timetable'
    },
    {
      id: 'L07',
      title: 'Food delivery free-delivery promo',
      category: 'Promo message',
      label: 'legit',
      text: 'Hungry? Enjoy free delivery today on all orders above Rs 199 plus 20% cashback with code TREAT20 inside the Zomato app!'
    },
    {
      id: 'L08',
      title: 'Telecom monthly bill reminder',
      category: 'Bill alert',
      label: 'legit',
      text: 'Airtel Postpaid: Your bill of Rs 599 for mobile 98XXXXXX12 is due on 10-Dec-2026. Pay at your convenience via the Airtel Thanks app.'
    },
    {
      id: 'L09',
      title: 'Plain Wikipedia reference link',
      category: 'Plain reference',
      label: 'legit',
      text: 'Here is a helpful article explaining how DNS works: https://en.wikipedia.org/wiki/Domain_Name_System'
    },
    {
      id: 'L10',
      title: 'Casual chat with no link',
      category: 'Casual message',
      label: 'legit',
      text: 'Hey, are we still meeting at the library at 4 PM for the project demo prep? Bring an extra USB-C cable if you have one.'
    }
  ];

  var ns = root.PhishLens = root.PhishLens || {};
  ns.SAMPLES = SAMPLES;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { SAMPLES: SAMPLES };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
