const sql = require('mssql');

const config = {
    server: 'localhost',
    port: 1433,
    user: 'sa',
    password: '123456',
    database: 'B44',
    options: {
        encrypt: false,
        trustServerCertificate: true,
    }
};

async function insertData() { 
    let pool;
    try {
        console.log("Attempting to connect to database...");
        pool = await sql.connect(config);
        console.log("✅ Connected to database");

        let transaction = new sql.Transaction(pool);
        await transaction.begin();
        console.log("Transaction started");
        
        const request = new sql.Request(transaction);

        try {
            console.log("Inserting RoomAvailability data...");
            const roomAvailabilityResult = await request.query(`
                INSERT INTO RoomAvailability (RoomNumber, RoomID, AvailableDate, IsAvailable)
                VALUES
                (101, 46, '2024-01-02', 1),
                (102, 47, '2024-01-01', 1),
                (103, 48, '2024-01-01', 0),
                (104, 49, '2024-01-01', 1),
                (105, 50, '2024-01-01', 1),
                (106, 51, '2024-01-01', 0),
                (107, 52, '2024-01-01', 1),
                (108, 53, '2024-01-01', 1),
                (109, 54, '2024-01-01', 1)
            `);
            console.log(`Inserted ${roomAvailabilityResult.rowsAffected} rows into RoomAvailability`);
            
            console.log("Inserting Reservations data...");
            const insertedReservations = await request.query(`
                INSERT INTO Reservations (UserID, RoomID, RoomNumber, CheckInDate, CheckOutDate, NumberOfGuests, TotalCost, IncludesBreakfast, PetCageSize, AllergyNotes, SheetPreference, CleaningPreference, ReservationStatus)
                OUTPUT inserted.ReservationID, inserted.UserID
                VALUES
                (73, 46, 101, '2024-01-10', '2024-01-15', 2, 750.00, 1, 'Medium', 'Nut allergy', 'Satin', 'Daily', 'Confirmed'),
                (74, 48, 103, '2024-01-05', '2024-01-10', 3, 1250.00, 0, 'Large', 'None', 'Wool', 'SkipOneDay', 'Confirmed'),
                (75, 51, 106, '2024-01-20', '2024-01-25', 4, 1000.00, 1, 'Small', 'Dust allergy', 'Satin', 'Daily', 'Confirmed'),
                (76, 49, 104, '2024-02-01', '2024-02-05', 2, 720.00, 1, NULL, 'None', 'Wool', 'Daily', 'Pending'),
                (77, 47, 102, '2024-01-15', '2024-01-20', 2, 500.00, 0, NULL, 'None', 'Satin', 'SkipOneDay', 'Confirmed'),
                (78, 53, 108, '2024-02-10', '2024-02-15', 2, 1100.00, 1, NULL, 'Lactose intolerant', 'Satin', 'Daily', 'Confirmed'),
                (79, 50, 105, '2024-01-25', '2024-01-30', 2, 450.00, 0, NULL, 'None', 'Wool', 'SkipOneDay', 'Cancelled'),
                (80, 52, 107, '2024-02-05', '2024-02-10', 2, 850.00, 1, 'Medium', 'None', 'Satin', 'Daily', 'Confirmed'),
                (81, 54, 109, '2024-02-15', '2024-02-20', 2, 475.00, 0, NULL, 'None', 'Wool', 'SkipOneDay', 'Pending');
            `);
            console.log(`Inserted ${insertedReservations.recordset.length} reservations`);
            
            const reservationsMap = new Map();
            insertedReservations.recordset.forEach(row => {
                reservationsMap.set(row.UserID, row.ReservationID);
            });
            
            console.log("Inserting Payments data...");
            const paymentsResult = await request.query(`
                INSERT INTO Payments (ReservationID, UserID, Amount, PaymentMethod, PaymentStatus, TransactionID)
                VALUES
                (${reservationsMap.get(73)}, 73, 750.00, 'CreditCard', 'Completed', 'TXN12345678'),
                (${reservationsMap.get(74)}, 74, 1250.00, 'Online Payment', 'Completed', 'TXN23456789'),
                (${reservationsMap.get(75)}, 75, 1000.00, 'Cash', 'Completed', 'TXN34567890'),
                (${reservationsMap.get(76)}, 76, 720.00, 'CreditCard', 'Pending', 'TXN45678901'),
                (${reservationsMap.get(77)}, 77, 500.00, 'Online Payment', 'Completed', 'TXN56789012'),
                (${reservationsMap.get(78)}, 78, 1100.00, 'CreditCard', 'Completed', 'TXN67890123'),
                (${reservationsMap.get(79)}, 79, 450.00, 'Cash', 'Failed', 'TXN78901234'),
                (${reservationsMap.get(80)}, 80, 850.00, 'Online Payment', 'Completed', 'TXN89012345'),
                (${reservationsMap.get(81)}, 81, 475.00, 'CreditCard', 'Pending', 'TXN90123456')
            `);
            console.log(`Inserted ${paymentsResult.rowsAffected} payments`);
            
            console.log("Inserting LoyaltyPrograms data...");
            const loyaltyResult = await request.query(`
                INSERT INTO LoyaltyPrograms (UserID, MembershipLevel)
                VALUES
                (73, 'Gold'),
                (74, 'Platinum'),
                (75, 'Silver'),
                (77, 'Gold'),
                (78, 'Platinum'),
                (80, 'Silver')
            `);
            console.log(`Inserted ${loyaltyResult.rowsAffected} loyalty programs`);
            
            console.log("Inserting Feedback data...");
            const feedbackResult = await request.query(`
                INSERT INTO Feedback (UserID, ReservationID, Rating, Comments)
                VALUES
                (73, ${reservationsMap.get(73)}, 5, 'Excellent service and comfortable room'),  
                (74, ${reservationsMap.get(74)}, 4, 'Great view but breakfast could be better'),  
                (75, ${reservationsMap.get(75)}, 5, 'Perfect for our family vacation'),  
                (77, ${reservationsMap.get(77)}, 3, 'Room was clean but quite noisy'),  
                (78, ${reservationsMap.get(78)}, 4, 'Very professional staff'),  
                (80, ${reservationsMap.get(80)}, 5, 'Will definitely come back again')  
            `);
            console.log(`Inserted ${feedbackResult.rowsAffected} feedback entries`);
            
            await transaction.commit();
            console.log("Transaction committed successfully");
        } catch (err) {
            console.error("Error during transaction:", err);
            await transaction.rollback();
            console.log("Transaction rolled back");
        }
    } catch (err) {
        console.error("❌ Database connection error:", err.message);
    } finally {
        if (pool) {
            await pool.close();
            console.log("🔌 Connection closed.");
        }
    }
}

// Add a promise handler to catch any unhandled rejections
insertData()
    .then(() => console.log("Script completed"))
    .catch(err => console.error("Unhandled error:", err));