//fetchdata.js
const sql = require("mssql");

const config = {
  server: 'localhost', // Try using 'localhost' instead of your PC name
  port: 1433, // Explicitly specify the port
  user: 'sa', // Replace with your SQL username (create one if needed)
  password: '123456', // Set password for the 'sa' account
  database: 'B44',
  options: {
      encrypt: false, // Disable encryption for local connections
      trustServerCertificate: true, // Trust self-signed certificates
  }
};

// Function to fetch required data

async function fetchData() {
  let pool;
  try {
    pool = await sql.connect(config);
    console.log("Connected to the database");

    // Create the user_discounts view
    await pool.request().query(`
      CREATE VIEW user_discounts AS
      SELECT 
          u.UserID,
          u.FirstName,
          u.LastName,
          lp.MembershipLevel,
          CASE 
              WHEN lp.MembershipLevel = 'Silver' THEN 20
              WHEN lp.MembershipLevel = 'Gold' THEN 15
              WHEN lp.MembershipLevel = 'Platinum' THEN 10
              ELSE 0
          END AS LoyaltyDiscount,
          CASE 
              WHEN p.PaymentMethod = 'CreditCard' THEN 5
              ELSE 0
          END AS CreditCardDiscount
      FROM Users u
      LEFT JOIN LoyaltyPrograms lp ON u.UserID = lp.UserID
      LEFT JOIN Reservations r ON u.UserID = r.UserID
      LEFT JOIN Payments p ON r.ReservationID = p.ReservationID;
    `);
    console.log("Created user_discounts view");
    // Create the Calculate_Final_Prices stored procedure
    await pool.request().query(`
      CREATE PROCEDURE Calculate_Final_Prices AS
      BEGIN
          SELECT 
              ud.UserID,
              ud.FirstName,
              ud.LastName,
              r.TotalCost,
              CONCAT(ud.LoyaltyDiscount, '%') AS LoyaltyDiscount,
              CONCAT(ud.CreditCardDiscount, '%') AS CreditCardDiscount,
              r.TotalCost * (1 - (ud.LoyaltyDiscount / 100.0)) * (1 - (ud.CreditCardDiscount / 100.0)) AS FinalPrice
          FROM user_discounts ud
          JOIN Reservations r ON ud.UserID = r.UserID
          JOIN Payments p ON r.ReservationID = p.ReservationID;
      END;
    `);
    console.log("Created Calculate_Final_Prices stored procedure");

    // Execute the Calculate_Final_Prices stored procedure
    let finalPrices = await pool.request().query(`EXEC Calculate_Final_Prices;`);
    console.log("\n💲 Final Prices with Discounts:", finalPrices.recordset);

    // 1. Users with More than 3 Reservations
    let frequentUsers = await pool.request().query(`
      SELECT u.UserID, u.FirstName, u.LastName, COUNT(r.ReservationID) AS TotalReservations
      FROM Users u
      JOIN Reservations r ON u.UserID = r.UserID
      GROUP BY u.UserID, u.FirstName, u.LastName
      HAVING COUNT(r.ReservationID) > 3
      ORDER BY TotalReservations DESC;
    `);
    console.log("\nUsers with More than 3 Reservations:", frequentUsers.recordset);

    // 2. Available Rooms for a Specific Date
    let checkDate = '2024-03-25';
    let availableRooms = await pool.request()
      .input("CheckDate", sql.Date, checkDate)
      .query(`
        SELECT r.RoomID, r.RoomNumber, r.RoomType, r.PricePerNight, r.Capacity
        FROM Rooms r
        WHERE NOT EXISTS (
          SELECT 1 FROM Reservations res
          WHERE res.RoomID = r.RoomID
          AND @CheckDate BETWEEN res.CheckInDate AND res.CheckOutDate
        );
      `);
    console.log("\n🏨 Available Rooms on", checkDate, ":", availableRooms.recordset);

    // 3. Get Top 5 Most Booked Rooms
    let topRooms = await pool.request().query(`
      SELECT r.RoomID, r.RoomNumber, r.RoomType, COUNT(res.ReservationID) AS TotalBookings
      FROM Rooms r
      JOIN Reservations res ON r.RoomID = res.RoomID
      GROUP BY r.RoomID, r.RoomNumber, r.RoomType
      ORDER BY TotalBookings DESC
      OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY;
    `);
    console.log("\n📊 Top 5 Most Booked Rooms:", topRooms.recordset);

    // 4. Total Revenue Generated
    let totalRevenue = await pool.request().query(`
      SELECT SUM(Amount) AS TotalRevenue FROM Payments WHERE PaymentStatus = 'Completed';
    `);
    console.log("\n💰 Total Revenue Generated:", totalRevenue.recordset[0].TotalRevenue || 0);

    // 5. Pending Reservations
    let pendingReservations = await pool.request().query(`
      SELECT r.ReservationID, u.FirstName, u.LastName, r.RoomNumber, r.CheckInDate, r.CheckOutDate
      FROM Reservations r
      JOIN Users u ON r.UserID = u.UserID
      WHERE r.ReservationStatus = 'Pending'
      ORDER BY r.CheckInDate ASC;
    `);
    console.log("\n🕒 Pending Reservations:", pendingReservations.recordset);

    // 6. Get User Payment History (Example User ID: 1)
    let userId = 1;
    let userPayments = await pool.request()
      .input("UserID", sql.Int, userId)
      .query(`
        SELECT p.PaymentID, r.ReservationID, p.Amount, p.PaymentMethod, p.PaymentStatus, p.PaymentDate
        FROM Payments p
        JOIN Reservations r ON p.ReservationID = r.ReservationID
        WHERE p.UserID = @UserID
        ORDER BY p.PaymentDate DESC;
      `);
    
    console.log("\n💳 User Payment History for UserID:", userId, ":", userPayments.recordset);

    console.log("\n🎉 All data fetched successfully!");
  } catch (err) {
    console.error("❌ Error fetching data:", err);
  } finally {
    if (pool) {
      await pool.close();
      console.log("🔌 Connection closed.");
    }
  }
}

// Run the function
fetchData();