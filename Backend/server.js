const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { poolPromise } = require('./db');
const sql = require('mssql');
const app = express();
app.use(express.urlencoded({ extended: true }));
require('dotenv').config();
app.use(cors({
    origin: 'http://localhost:3000', // Explicitly set your frontend origin
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json()); // ✅ THIS IS REQUIRED
app.use(bodyParser.json());




async function hashAllPasswords() {
    const pool = await poolPromise;
    const transaction = new sql.Transaction(pool);
    
    try {
        await transaction.begin();
        
        // Create Config table if it doesn't exist
        await transaction.request()
            .query(`IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'Config')
                   CREATE TABLE Config (
                       ConfigKey NVARCHAR(50) PRIMARY KEY,
                       ConfigValue NVARCHAR(255),
                       LastUpdated DATETIME DEFAULT GETDATE()
                   )`);

        // Check if hashing was already done
        const checkResult = await transaction.request()
            .query(`SELECT ConfigValue FROM Config WHERE ConfigKey = 'passwords_hashed'`);
        
        if (checkResult.recordset.length > 0) {
            console.log('Passwords already hashed - skipping');
            await transaction.commit();
            return;
        }

        // Get only unhashed passwords (those not starting with bcrypt pattern)
        const usersResult = await transaction.request()
            .query(`SELECT UserID, Password FROM Users 
                    WHERE Password NOT LIKE '$2a$%' 
                    AND Password IS NOT NULL 
                    AND Password <> ''`);
        
        if (usersResult.recordset.length === 0) {
            console.log('All passwords appear to be hashed already');
            await transaction.request()
                .query(`INSERT INTO Config (ConfigKey, ConfigValue) 
                         VALUES ('passwords_hashed', 'true')`);
            await transaction.commit();
            return;
        }

        // Hash each password
        for (const user of usersResult.recordset) {
            const hashedPassword = await bcrypt.hash(user.Password, 10);
            await transaction.request()
                .input('UserID', sql.Int, user.UserID)
                .input('Password', sql.NVarChar(255), hashedPassword)
                .query('UPDATE Users SET Password = @Password WHERE UserID = @UserID');
        }

        // Mark as complete
        await transaction.request()
            .query(`INSERT INTO Config (ConfigKey, ConfigValue) 
                     VALUES ('passwords_hashed', 'true')`);
        
        await transaction.commit();
        console.log(`Successfully hashed ${usersResult.recordset.length} passwords`);
    } catch (error) {
        await transaction.rollback();
        console.error('Error in hashAllPasswords:', error);
    }
}
// Run the function
hashAllPasswords();




// Login endpoint
app.post('/auth/login', async (req, res) => {
    console.log("Login endpoint hit");
    try {
        const { email, password } = req.body;
        console.log("Login attempt for:", email);

        if (!email || typeof email !== 'string' || !email.includes('@')) {
            return res.status(400).json({ 
                success: false,
                message: 'Valid email is required' 
            });
        }

        const pool = await poolPromise;
        const result = await pool.request()
            .input('email', sql.NVarChar(100), email)
            .query('SELECT UserID, FirstName, LastName, Email,  Password, IsAdmin FROM Users WHERE Email = @email');

        if (result.recordset.length === 0) {
            console.log("No user found with email:", email);
            return res.status(401).json({ 
                success: false,
                message: 'Invalid credentials' 
            });
        }

        const user = result.recordset[0];
        console.log("Found user:", user.UserID);

        const isMatch = await bcrypt.compare(password, user.Password);
        console.log("Password match result:", isMatch);

        if (!isMatch) {
            return res.status(401).json({ 
                success: false,
                message: 'Invalid credentials' 
            });
        }

        const token = jwt.sign(
            { 
                UserID: user.UserID, 
                Email: user.Email,
                IsAdmin: user.IsAdmin || false 
            }, 
            process.env.JWT_SECRET || 'your-secret-key',
            { expiresIn: '1h' }
        );

        console.log("Login successful for:", email);
        res.json({ 
            success: true,
            token,
            user: {
                UserID: user.UserID,
                FirstName: user.FirstName,
                LastName: user.LastName,
                Email: user.Email,
                IsAdmin: user.IsAdmin || false
            }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ 
            success: false,
            message: 'Server error',
            error: error.message 
        });
    }
});
  

  
app.post('/auth/register', async (req, res) => {
    console.log("Received data:", req.body);
    try {
      const { FirstName, LastName, Email, Password, PhoneNumber, cnic } = req.body;
      console.log("Password before hash:", Password); 
      // 1. Add proper validation for password
      if (!Password || typeof Password !== 'string' || Password.length < 8) {
        return res.status(400).json({ 
          success: false,
          message: "Password must be at least 8 characters" 
        });
      }
  
      // 2. Verify password exists before hashing
      console.log("Password before hash:", Password); // Debug log
  
      // 3. Secure hashing with error handling
      let hashedPassword;
      try {
        const salt = await bcrypt.genSalt(10);
        hashedPassword = await bcrypt.hash(Password, salt);
        console.log("Hashing successful"); // Debug log
      } catch (hashError) {
        console.error("Hashing failed:", hashError);
        return res.status(500).json({
          success: false,
          message: "Password processing failed",
          error: hashError.message
        });
      }
  
      const pool = await poolPromise;
      const result = await pool.request()
        .input('FirstName', sql.NVarChar(50), FirstName)
        .input('LastName', sql.NVarChar(50), LastName)
        .input('Email', sql.NVarChar(100), Email)
        .input('Password', sql.NVarChar(255), hashedPassword)
        .input('PhoneNumber', sql.NVarChar(15), PhoneNumber)
        .input('cnic', sql.NVarChar(13), cnic || null)
        .query(`INSERT INTO Users (FirstName, LastName, Email, Password, PhoneNumber, cnic)
          VALUES (@FirstName, @LastName, @Email, @Password, @PhoneNumber, @cnic)
        `);
  
      res.status(201).json({ success: true, message: "Registered successfully" });
  
    } catch (error) {
      console.error("Full registration error:", error);
      res.status(500).json({
        success: false,
        message: "Registration failed .....",
        error: process.env.NODE_ENV === 'development' ? error.message : undefined
      });
    }
  });

  app.post('/auth/password-verify', async (req, res) => {
    try {
        console.log("Received data:", req.body);
        const { email, phone, cnic } = req.body;

        // Validation
        if (!email || !phone || !cnic) {
            return res.status(400).json({
                success: false,
                message: 'Email, phone, and CNIC are required'
            });
        }

        const pool = await poolPromise;
        const result = await pool.request()
            .input('email', sql.NVarChar(100), email)
            .input('phone', sql.NVarChar(15), phone)
            .input('cnic', sql.NVarChar(15), cnic)
            .query(`
                SELECT UserID 
                FROM Users 
                WHERE Email = @email 
                AND PhoneNumber = @phone
                AND cnic = @cnic
            `);

        if (result.recordset.length === 0) {
            return res.status(401).json({
                success: false,
                message: 'Verification failed. Information does not match our records.'
            });
        }

        // Check if JWT_SECRET is available
        if (!process.env.JWT_SECRET) {
            console.error('JWT_SECRET is not configured');
            return res.status(500).json({
                success: false,
                message: 'Server configuration error'
            });
        }

        const userId = result.recordset[0].UserID; // Assuming UserID exists in the result
        
        // Generate token with user identifier
        const resetToken = jwt.sign(
            { 
                userId, // Include user ID in the token
                email,
                purpose: 'password_reset'
                // removed 'verified' flag as it's redundant after successful DB check
            },
            process.env.JWT_SECRET,
            { expiresIn: '10m' } // 10-minute expiration
        );

        res.json({
            success: true,
            resetToken,
            message: 'Identity verified. You may now reset your password.'
        });

    } catch (error) {
        console.error('Verification error:', error);
        res.status(500).json({
            success: false,
            message: 'Verification process failed',
            error: error.message
        });
    }
});


app.put('/PaymentComplete/:reservationId/:PaymentMethod', async (req, res) => {
    try {
        const reservationId = req.params.reservationId;
        const paymentMethod = req.params.PaymentMethod;

        // Validate inputs
        if (!reservationId || !paymentMethod) {
            return res.status(400).json({ 
                success: false,
                message: 'Missing required parameters (reservationId, PaymentMethod)' 
            });
        }

        // Validate payment method
        const validPaymentMethods = ['CreditCard', 'Cash', 'Online Payment'];
        if (!validPaymentMethods.includes(paymentMethod)) {
            return res.status(400).json({ 
                success: false,
                message: 'Invalid payment method. Must be one of: CreditCard, Cash, Online Payment'
            });
        }

        const pool = await poolPromise;
        
        // Get all necessary reservation details
        const reservationDetails = await pool.request()
            .input('ReservationID', sql.Int, reservationId)
            .query(`
                SELECT 
                    r.UserID, 
                    r.RoomID,
                    r.CheckInDate,
                    r.CheckOutDate,
                    rm.PricePerNight,
                    DATEDIFF(day, r.CheckInDate, r.CheckOutDate) AS Nights
                FROM Reservations r
                JOIN Rooms rm ON r.RoomID = rm.RoomID
                WHERE r.ReservationID = @ReservationID
            `);

        if (reservationDetails.recordset.length === 0) {
            return res.status(404).json({ 
                success: false,
                message: 'Reservation not found' 
            });
        }

        const { UserID, RoomID, PricePerNight, Nights } = reservationDetails.recordset[0];
        const amount = PricePerNight * Nights;

        // Check if payment already exists
        const paymentExists = await pool.request()
            .input('ReservationID', sql.Int, reservationId)
            .query('SELECT PaymentID FROM Payments WHERE ReservationID = @ReservationID');

        if (paymentExists.recordset.length > 0) {
            // Update existing payment
            await pool.request()
                .input('ReservationID', sql.Int, reservationId)
                .input('PaymentMethod', sql.NVarChar(20), paymentMethod)
                .input('Amount', sql.Decimal(10, 2), amount)
                .query(`
                    UPDATE Payments SET
                        PaymentMethod = @PaymentMethod,
                        Amount = @Amount,
                        PaymentStatus = 'Completed',
                        PaymentDate = GETDATE()
                    WHERE ReservationID = @ReservationID
                `);
        } else {
            // Create new payment
            await pool.request()
                .input('ReservationID', sql.Int, reservationId)
                .input('UserID', sql.Int, UserID)
                .input('PaymentMethod', sql.NVarChar(20), paymentMethod)
                .input('Amount', sql.Decimal(10, 2), amount)
                .query(`
                    INSERT INTO Payments (
                        ReservationID,
                        UserID,
                        Amount,
                        PaymentMethod,
                        PaymentStatus,
                        PaymentDate
                    ) VALUES (
                        @ReservationID,
                        @UserID,
                        @Amount,
                        @PaymentMethod,
                        'Completed',
                        GETDATE()
                    )
                `);
        }

        // Update reservation status
        await pool.request()
            .input('ReservationID', sql.Int, reservationId)
            .query(`
                UPDATE Reservations
                SET ReservationStatus = 'Confirmed'
                WHERE ReservationID = @ReservationID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Payment completed successfully',
            details: {
                reservationId,
                userId: UserID,
                roomId: RoomID,
                paymentMethod,
                amount: amount.toFixed(2),
                nights: Nights,
                pricePerNight: PricePerNight,
                completedAt: new Date().toISOString()
            }
        });

    } catch (error) {
        console.error('Payment processing error:', error);
        res.status(500).json({ 
            success: false,
            message: 'Payment processing failed',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

app.get('/auth/payableamount/:userId', async (req, res) => {
    try {
        const { userId } = req.params;
        
        if (!userId || isNaN(userId)) {
            return res.status(400).json({
                success: false,
                message: 'Valid UserID is required'
            });
        }

        const pool = await poolPromise;
        
        const result = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT COALESCE(SUM(CAST(Amount AS FLOAT)), 0) as totalPayableAmount
                FROM Payments
                WHERE UserID = @userId
                AND PaymentStatus = 'Pending'
            `);
        
        // Explicitly convert to number
        const payableAmount = Number(result.recordset[0].totalPayableAmount);
        
        res.status(200).json({ 
            success: true,
            totalPayableAmount: payableAmount  // Now definitely a number
        });
    } catch (err) {
        console.error('Error fetching payable amount:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching payable amount',
            error: err.message 
        });
    }
});



app.post('/auth/password-update', async (req, res) => {
    const { resetToken, newPassword } = req.body;

    // Basic validation
    if (!resetToken || !newPassword || newPassword.length < 8) {
        return res.status(400).json({
            success: false,
            message: 'Valid token and password (min 8 chars) required'
        });
    }

    try {
        // Verify token
        const decoded = jwt.verify(resetToken, process.env.JWT_SECRET);
        
        // Check token purpose only (remove verified check)
        if (decoded.purpose !== 'password_reset') {
            return res.status(401).json({
                success: false,
                message: 'Invalid token purpose. Please restart the process.'
            });
        }

        // Hash new password
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(newPassword, salt);

        // Update password in database
        const pool = await poolPromise;
        const result = await pool.request()
            .input('UserID', sql.Int, decoded.userId) // Using userId from token
            .input('Password', sql.NVarChar(255), hashedPassword)
            .query('UPDATE Users SET Password = @Password WHERE UserID = @UserID');

        // Check if update was successful (MSSQL specific check)
        if (result.rowsAffected[0] === 0) {
            return res.status(404).json({
                success: false,
                message: 'User not found or password not updated'
            });
        }

        res.json({
            success: true,
            message: 'Password updated successfully'
        });

    } catch (error) {
        console.error('Password update error:', error);
        
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({
                success: false,
                message: 'Token expired. Please restart the password reset process.'
            });
        }

        if (error.name === 'JsonWebTokenError') {
            return res.status(401).json({
                success: false,
                message: 'Invalid token. Please restart the process.'
            });
        }

        res.status(500).json({
            success: false,
            message: 'Password update failed',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});
  
// Add this with your other auth routes
app.get('/auth/me', async (req, res) => {
    try {
      // 1. Get token from header
      const token = req.headers.authorization?.split(' ')[1];
      
      if (!token) {
        return res.status(401).json({ message: 'Not authenticated' });
      }
  
      // 2. Verify token
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      
      // 3. Fetch user data from database
      const pool = await poolPromise;
      const result = await pool.request()
        .input('UserID', sql.Int, decoded.UserID)
        .query('SELECT UserID, FirstName, LastName, Email, IsAdmin FROM Users WHERE UserID = @UserID');
  
      if (result.recordset.length === 0) {
        return res.status(404).json({ message: 'User not found' });
      }
  
      // 4. Return user data (without sensitive info)
      const user = result.recordset[0];
      res.json(user);
      
    } catch (error) {
      console.error('Auth check error:', error);
      if (error.name === 'JsonWebTokenError') {
        return res.status(401).json({ message: 'Invalid token' });
      }
      res.status(500).json({ message: 'Server error' });
    }
  });


const PORT = process.env.PORT || 5000;

app.listen(PORT, () => console.log(`Server is running on ${PORT}`));



// 1. Users with more than 3 reservations
app.get('/reports/frequent-users', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT u.UserID, u.FirstName, u.LastName, COUNT(r.ReservationID) AS TotalReservations
            FROM Users u
            JOIN Reservations r ON u.UserID = r.UserID
            GROUP BY u.UserID, u.FirstName, u.LastName
            HAVING COUNT(r.ReservationID) > 0
            ORDER BY TotalReservations DESC
        `);

        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching frequent users:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching frequent users',
            error: err.message 
        });
    }
});

// 2. Available rooms for specific date
app.post('/rooms/available-by-date', async (req, res) => {
    try {
        const { date } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('Date', sql.Date, date)
            .query(`
                SELECT r.RoomID, r.RoomNumber, r.RoomType, r.PricePerNight, r.Capacity
                FROM Rooms r
                WHERE NOT EXISTS (
                    SELECT 1 FROM Reservations res
                    WHERE res.RoomID = r.RoomID
                    AND @Date BETWEEN res.CheckInDate AND res.CheckOutDate
                )
            `);

        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching available rooms:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching available rooms',
            error: err.message 
        });
    }
});

// 3. Top 2 most booked rooms
app.get('/reports/top-rooms', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT TOP 2
                r.RoomID, r.RoomNumber, r.RoomType, 
                COUNT(res.ReservationID) AS TotalBookings
            FROM Rooms r
            JOIN Reservations res ON r.RoomID = res.RoomID
            GROUP BY r.RoomID, r.RoomNumber, r.RoomType
            ORDER BY TotalBookings DESC
        `);

        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching top rooms:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching top rooms',
            error: err.message 
        });
    }
});


// 4. Total revenue generated
app.get('/reports/total-revenue', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT SUM(Amount) AS TotalRevenue 
            FROM Payments 
            WHERE PaymentStatus = 'Completed'
        `);

        res.status(200).json({ 
            success: true,
            data: result.recordset[0]
        });
    } catch (err) {
        console.error('Error fetching total revenue:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching total revenue',
            error: err.message 
        });
    }
});

// 5. Pending reservations
app.get('/reservations/pending', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT r.ReservationID, u.FirstName, u.LastName, 
                   r.RoomNumber, r.CheckInDate, r.CheckOutDate
            FROM Reservations r
            JOIN Users u ON r.UserID = u.UserID
            WHERE r.ReservationStatus = 'Pending'
            ORDER BY r.CheckInDate ASC
        `);

        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching pending reservations:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching pending reservations',
            error: err.message 
        });
    }
});

// 6. User payment history
app.get('/users/:id/payment-history', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('UserID', sql.Int, id)
            .query(`
                SELECT p.PaymentID, r.ReservationID, p.Amount, 
                       p.PaymentMethod, p.PaymentStatus, p.PaymentDate
                FROM Payments p
                JOIN Reservations r ON p.ReservationID = r.ReservationID
                WHERE p.UserID = @UserID
                ORDER BY p.PaymentDate DESC
            `);

        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching payment history:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching payment history',
            error: err.message 
        });
    }
});

// 7. Final prices with discounts 
app.get('/reports/final-prices', async (req, res) => {
    try {
        const pool = await poolPromise;
        
        const finalPrices = await pool.request().query('EXEC Calculate_Final_Prices;');
        
        res.status(200).json({ 
            success: true,
            data: finalPrices.recordset
        });
    } catch (err) {
        console.error('Error calculating final prices:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error calculating final prices',
            error: err.message 
        });
    }
});

// ==================== USERS ====================
app.get('/users', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query('SELECT * FROM Users');
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching users:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching users',
            error: err.message 
        });
    }
});


app.put('/promote-to-admin/:userId', async (req, res) => {
    try {
        const { userId } = req.params;

        // Validate input
        if (!userId || isNaN(userId)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid user ID'
            });
        }

        const pool = await poolPromise;
        
        // 1. Verify user exists
        const userCheck = await pool.request()
            .input('userId', sql.Int, userId)
            .query('SELECT UserID FROM Users WHERE UserID = @userId');
        
        if (userCheck.recordset.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        // 2. Update user to admin
        await pool.request()
            .input('userId', sql.Int, userId)
            .query('UPDATE Users SET IsAdmin = 1 WHERE UserID = @userId');

        // 3. Return success
        res.status(200).json({
            success: true,
            message: 'User promoted to admin successfully',
            data: {
                userId,
                promotedAt: new Date().toISOString()
            }
        });

    } catch (error) {
        console.error('Promotion error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to promote user to admin',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

app.get('/usersBasic', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query('SELECT * FROM Users where IsAdmin=0');
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching users:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching users',
            error: err.message 
        });
    }
});

app.post('/users', async (req, res) => {
    try {
        const { FirstName, LastName, Email, cnic, Password, PhoneNumber } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('FirstName', sql.NVarChar(50), FirstName)
            .input('LastName', sql.NVarChar(50), LastName)
            .input('Email', sql.NVarChar(100), Email)
            .input('cnic', sql.NVarChar(13), cnic)
            .input('Password', sql.NVarChar(255), Password)
            .input('PhoneNumber', sql.NVarChar(15), PhoneNumber)
            .query(`
                INSERT INTO Users (FirstName, LastName, Email, cnic, Password, PhoneNumber)
                VALUES (@FirstName, @LastName, @Email, @cnic, @Password, @PhoneNumber)
            `);

        res.status(201).json({ 
            success: true,
            message: 'User created successfully'
        });
    } catch (error) {
        console.error('Error creating user:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error creating user', 
            error: error.message 
        });
    }
});

// ==================== ROOMS ====================
app.put('/rooms/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { RoomNumber, RoomType, roomdes, PricePerNight, Capacity, HasPoolView, AllowsPets } = req.body;
        const pool = await poolPromise;
        const result = await pool.
        request()
            .input('RoomID', sql.Int, id)
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('RoomType', sql.NVarChar(50), RoomType)
            .input('roomdes', sql.NVarChar(sql.MAX), roomdes)
            .input('PricePerNight', sql.Decimal(10, 2), PricePerNight)
            .input('Capacity', sql.Int, Capacity)
            .input('HasPoolView', sql.Bit, HasPoolView)
            .input('AllowsPets', sql.Bit, AllowsPets)
            .query(`
                UPDATE Rooms 
                SET RoomNumber = @RoomNumber,
                    RoomType = @RoomType,
                    roomdes = @roomdes,
                    PricePerNight = @PricePerNight,
                    Capacity = @Capacity,
                    HasPoolView = @HasPoolView,
                    AllowsPets = @AllowsPets
                WHERE RoomID = @RoomID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Room updated successfully'
        });
    } catch (error) {
        console.error('Error updating room:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating room', 
            error: error.message 
        });
    }
});

// ==================== ROOMS ====================
app.put('/rooms/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { RoomNumber, RoomType, roomdes, PricePerNight, Capacity, HasPoolView, AllowsPets } = req.body;
        const pool = await poolPromise;
        const result = await pool.
        request()
            .input('RoomID', sql.Int, id)
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('RoomType', sql.NVarChar(50), RoomType)
            .input('roomdes', sql.NVarChar(sql.MAX), roomdes)
            .input('PricePerNight', sql.Decimal(10, 2), PricePerNight)
            .input('Capacity', sql.Int, Capacity)
            .input('HasPoolView', sql.Bit, HasPoolView)
            .input('AllowsPets', sql.Bit, AllowsPets)
            .query(`
                UPDATE Rooms 
                SET RoomNumber = @RoomNumber,
                    RoomType = @RoomType,
                    roomdes = @roomdes,
                    PricePerNight = @PricePerNight,
                    Capacity = @Capacity,
                    HasPoolView = @HasPoolView,
                    AllowsPets = @AllowsPets
                WHERE RoomID = @RoomID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Room updated successfully'
        });
    } catch (error) {
        console.error('Error updating room:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating room', 
            error: error.message 
        });
    }
});

app.delete('/rooms/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('RoomID', sql.Int, id)
            .query('DELETE FROM Rooms WHERE RoomID = @RoomID');

        res.status(200).json({ 
            success: true,
            message: 'Room deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting room:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting room', 
            error: error.message 
        });
    }
});

app.get('/rooms', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query('SELECT * FROM Rooms');
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching rooms:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching rooms',
            error: err.message 
        });
    }
});

app.post('/rooms', async (req, res) => {
    try {
        const { RoomNumber, RoomType, roomdes, PricePerNight, Capacity, HasPoolView, AllowsPets } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('RoomType', sql.NVarChar(50), RoomType)
            .input('roomdes', sql.NVarChar(sql.MAX), roomdes)
            .input('PricePerNight', sql.Decimal(10, 2), PricePerNight)
            .input('Capacity', sql.Int, Capacity)
            .input('HasPoolView', sql.Bit, HasPoolView)
            .input('AllowsPets', sql.Bit, AllowsPets)
            .query(`
                INSERT INTO Rooms (RoomNumber, RoomType, roomdes, PricePerNight, Capacity, HasPoolView, AllowsPets)
                VALUES (@RoomNumber, @RoomType, @roomdes, @PricePerNight, @Capacity, @HasPoolView, @AllowsPets)
            `);

        res.status(201).json({ 
            success: true,
            message: 'Room created successfully'
        });
    } catch (error) {
        console.error('Error creating room:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error creating room', 
            error: error.message 
        });
    }
});

// ==================== RESERVATIONS ====================
// Updated /reservations/:userId endpoint
app.get('/reservations/:userId', async (req, res) => {
    try {
        const { userId } = req.params;
        const pool = await poolPromise;
        
        const result = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT r.ReservationID, r.TotalCost as TotalAmount
                FROM Reservations r
                WHERE r.UserID = @userId 
                AND r.ReservationStatus = 'Pending'
            `);

        res.json(result.recordset);
    } catch (error) {
        console.error('Database error:', {
            message: error.message,
            code: error.code,
            stack: error.stack
        });
        res.status(500).json({ 
            error: 'Failed to fetch reservations',
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});
// Backend: Get amount for specific reservation
app.get('/reservationsAmount/:reservationId', async (req, res) => {
    try {
        const { reservationId } = req.params;
        const pool = await poolPromise;
        
        // Convert to integer explicitly
        const reservationIdInt = parseInt(reservationId);
        if (isNaN(reservationIdInt)) {
            return res.status(400).json({ error: 'Invalid reservation ID format' });
        }

        const result = await pool.request()
            .input('reservationId', sql.Int, reservationIdInt)
            .query(`
                SELECT TotalCost as amount
                FROM Reservations
                WHERE ReservationID = @reservationId
            `);

        // Return the first record or empty object if not found
        res.json(result.recordset[0] || { amount: 0 });
        
    } catch (error) {
        console.error('Database error:', {
            message: error.message,
            code: error.code,
            stack: error.stack
        });
        res.status(500).json({ 
            error: 'Failed to fetch reservation amount',
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});
app.get('/reservations', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT r.*, u.FirstName, u.LastName, rm.RoomNumber, rm.RoomType
            FROM Reservations r
            JOIN Users u ON r.UserID = u.UserID
            JOIN Rooms rm ON r.RoomID = rm.RoomID
        `);
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching reservations:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching reservations',
            error: err.message 
        });
    }
});

app.post('/reservations', async (req, res) => {
    let transaction;
    try {
        const pool = await poolPromise;
        transaction = new sql.Transaction(pool);
        await transaction.begin();

        const { UserID, RoomID, RoomNumber, CheckInDate, CheckOutDate, NumberOfGuests, 
                TotalCost, IncludesBreakfast, PetCageSize, AllergyNotes, SheetPreference, 
                CleaningPreference, PaymentMethod } = req.body;

        // 1. Create reservation
        const reservationRequest = new sql.Request(transaction);
        const reservationResult = await reservationRequest
            .input('UserID', sql.Int, UserID)
            .input('RoomID', sql.Int, RoomID)
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('CheckInDate', sql.Date, CheckInDate)
            .input('CheckOutDate', sql.Date, CheckOutDate)
            .input('NumberOfGuests', sql.Int, NumberOfGuests)
            .input('TotalCost', sql.Decimal(10, 2), TotalCost)
            .input('IncludesBreakfast', sql.Bit, IncludesBreakfast)
            .input('PetCageSize', sql.NVarChar(20), PetCageSize)
            .input('AllergyNotes', sql.NVarChar(sql.MAX), AllergyNotes)
            .input('SheetPreference', sql.NVarChar(10), SheetPreference)
            .input('CleaningPreference', sql.NVarChar(20), CleaningPreference)
            .query(`
                INSERT INTO Reservations (
                    UserID, RoomID, RoomNumber, CheckInDate, CheckOutDate, NumberOfGuests,
                    TotalCost, IncludesBreakfast, PetCageSize, AllergyNotes, SheetPreference,
                    CleaningPreference, ReservationStatus
                )
                OUTPUT INSERTED.ReservationID
                VALUES (
                    @UserID, @RoomID, @RoomNumber, @CheckInDate, @CheckOutDate, @NumberOfGuests,
                    @TotalCost, @IncludesBreakfast, @PetCageSize, @AllergyNotes, @SheetPreference,
                    @CleaningPreference, 'Pending'
                )
            `);

        const reservationId = reservationResult.recordset[0].ReservationID;

        // 2. Create payment with the reservation ID
        const paymentRequest = new sql.Request(transaction);
        await paymentRequest
            .input('ReservationID', sql.Int, reservationId)
            .input('UserID', sql.Int, UserID)
            .input('Amount', sql.Decimal(10, 2), TotalCost)
            .input('PaymentMethod', sql.NVarChar(20), PaymentMethod || 'Cash') // Default to 'Pending' if not provided
            .input('PaymentStatus', sql.NVarChar(20), 'Pending') // Always set to 'Pending'
            .query(`
                INSERT INTO Payments (
                    ReservationID, 
                    UserID, 
                    Amount, 
                    PaymentMethod, 
                    PaymentStatus,
                    PaymentDate
                )
                VALUES (
                    @ReservationID, 
                    @UserID, 
                    @Amount, 
                    @PaymentMethod, 
                    @PaymentStatus,
                    GETDATE()
                )
            `);

        await transaction.commit();

        res.status(201).json({ 
            success: true,
            message: 'Reservation and payment created successfully',
            reservationId: reservationId,
            paymentDetails: {
                status: 'Pending',
                method: PaymentMethod || 'Pending' // Reflect what was stored
            }
        });

    } catch (error) {
        if (transaction) await transaction.rollback();
        console.error('Error in reservation creation:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error creating reservation and payment',
            error: error.message
        });
    }
});

// PUT endpoint to cancel a reservation
// PUT endpoint to cancel a reservation (admin version)
app.put('/Cancelreservations/:reservationId', async (req, res) => {
    try {
        const { reservationId } = req.params;
       

        // Validate input
        if (!reservationId || isNaN(reservationId)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid reservation ID'
            });
        }

        const pool = await poolPromise;
        
        // 1. Verify reservation exists
        const reservation = await pool.request()
            .input('reservationId', sql.Int, reservationId)
            .query(`
                SELECT ReservationID, UserID 
                FROM Reservations 
                WHERE ReservationID = @reservationId
            `);
        
        if (reservation.recordset.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Reservation not found'
            });
        }

        const userId = reservation.recordset[0].UserID;

        // 2. Update reservation status
        await pool.request()
            .input('reservationId', sql.Int, reservationId)
            .query(`
                UPDATE Reservations 
                SET ReservationStatus = 'Cancelled'
             
             WHERE ReservationID = @reservationId
            `);

        // 3. Optional: Add to audit log or send notification to user
        // await logCancellation(userId, reservationId, cancellationReason);

        // 4. Return success
        res.status(200).json({
            success: true,
            message: 'Reservation cancelled successfully',
            data: {
                reservationId,
                userId,
                cancelledAt: new Date().toISOString()
            }
        });

    } catch (error) {
        console.error('Cancellation error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to cancel reservation',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});
// ==================== PAYMENTS ====================
app.get('/payments', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT p.*, u.FirstName, u.LastName, r.CheckInDate, r.CheckOutDate
            FROM Payments p
            JOIN Users u ON p.UserID = u.UserID
            JOIN Reservations r ON p.ReservationID = r.ReservationID
        `);
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching payments:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching payments',
            error: err.message 
        });
    }
});

app.post('/payments', async (req, res) => {
    try {
        const { ReservationID, UserID, Amount, PaymentMethod, PaymentStatus } = req.body;
        const pool = await poolPromise;
        
        // First verify the reservation exists
        const reservationCheck = await pool.request()
            .input('ReservationID', sql.Int, ReservationID)
            .query('SELECT 1 FROM Reservations WHERE ReservationID = @ReservationID');
            
        if (reservationCheck.recordset.length === 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid ReservationID'
            });
        }

        const result = await pool.request()
            .input('ReservationID', sql.Int, ReservationID)
            .input('UserID', sql.Int, UserID)
            .input('Amount', sql.Decimal(10, 2), Amount)
            .input('PaymentMethod', sql.NVarChar(20), PaymentMethod)
            .input('PaymentStatus', sql.NVarChar(20), PaymentStatus || 'Pending')
            .query(`
                INSERT INTO Payments (ReservationID, UserID, Amount, PaymentMethod, PaymentStatus)
                VALUES (@ReservationID, @UserID, @Amount, @PaymentMethod, @PaymentStatus)
            `);

        res.status(201).json({ 
            success: true,
            message: 'Payment created successfully'
        });
    } catch (error) {
        console.error('Error creating payment:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error creating payment', 
            error: error.message 
        });
    }
});

// ==================== LOYALTY PROGRAMS ====================
app.get('/loyalty-programs', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT lp.*, u.FirstName, u.LastName
            FROM LoyaltyPrograms lp
            JOIN Users u ON lp.UserID = u.UserID
        `);
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching loyalty programs:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching loyalty programs',
            error: err.message 
        });
    }
});

app.post('/loyalty-programs', async (req, res) => {
    try {
        const { UserID, MembershipLevel } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('UserID', sql.Int, UserID)
            .input('MembershipLevel', sql.NVarChar(20), MembershipLevel || 'None')
            .query(`
                INSERT INTO LoyaltyPrograms (UserID, MembershipLevel)
                VALUES (@UserID, @MembershipLevel)
            `);

        res.status(201).json({ 
            success: true,
            message: 'Loyalty program created successfully'
        });
    } catch (error) {
        console.error('Error creating loyalty program:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error creating loyalty program', 
            error: error.message 
        });
    }
});

// ==================== FEEDBACK ====================
app.get('/feedback', async (req, res) => {
    try {
        const pool = await poolPromise;
        const result = await pool.request().query(`
            SELECT f.*, u.FirstName, u.LastName, r.RoomNumber
            FROM Feedback f
            JOIN Users u ON f.UserID = u.UserID
            JOIN Reservations r ON f.ReservationID = r.ReservationID
        `);
        
        res.status(200).json({ 
            success: true,
            data: result.recordset
        });
    } catch (err) {
        console.error('Error fetching feedback:', err);
        res.status(500).json({ 
            success: false,
            message: 'Error fetching feedback',
            error: err.message 
        });
    }
});

app.post('/feedback', async (req, res) => {
    try {
        const { UserID, ReservationID, Rating, Comments } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('UserID', sql.Int, UserID)
            .input('ReservationID', sql.Int, ReservationID)
            .input('Rating', sql.Int, Rating)
            .input('Comments', sql.NVarChar(240), Comments)
            .query(`
                INSERT INTO Feedback (UserID, ReservationID, Rating, Comments)
                VALUES (@UserID, @ReservationID, @Rating, @Comments)
            `);

        res.status(201).json({ 
            success: true,
            message: 'Feedback created successfully'
        });
    } catch (error) {
        console.error('Error creating feedback:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error creating feedback', 
            error: error.message 
        });
    }
});




// ==================== USERS ====================
app.put('/users/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { FirstName, LastName, Email, cnic, PasswordHash, PhoneNumber } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('UserID', sql.Int, id)
            .input('FirstName', sql.NVarChar(50), FirstName)
            .input('LastName', sql.NVarChar(50), LastName)
            .input('Email', sql.NVarChar(100), Email)
            .input('cnic', sql.NVarChar(13), cnic)
            .input('PasswordHash', sql.NVarChar(255), PasswordHash)
            .input('PhoneNumber', sql.NVarChar(15), PhoneNumber)
            .query(`
                UPDATE Users 
                SET FirstName = @FirstName, 
                    LastName = @LastName, 
                    Email = @Email, 
                    cnic = @cnic, 
                    PasswordHash = @PasswordHash, 
                    PhoneNumber = @PhoneNumber
                WHERE UserID = @UserID
            `);

        res.status(200).json({ 
            success: true,
            message: 'User updated successfully'
        });
    } catch (error) {
        console.error('Error updating user:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating user', 
            error: error.message 
        });
    }
});

app.delete('/users/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('UserID', sql.Int, id)
            .query('DELETE FROM Users WHERE UserID = @UserID');

        res.status(200).json({ 
            success: true,
            message: 'User deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting user:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting user', 
            error: error.message 
        });
    }
});



// ==================== RESERVATIONS ====================
app.put('/reservations/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { UserID, RoomID, RoomNumber, CheckInDate, CheckOutDate, NumberOfGuests, 
                TotalCost, IncludesBreakfast, PetCageSize, AllergyNotes, SheetPreference, 
                CleaningPreference, ReservationStatus } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('ReservationID', sql.Int, id)
            .input('UserID', sql.Int, UserID)
            .input('RoomID', sql.Int, RoomID)
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('CheckInDate', sql.Date, CheckInDate)
            .input('CheckOutDate', sql.Date, CheckOutDate)
            .input('NumberOfGuests', sql.Int, NumberOfGuests)
            .input('TotalCost', sql.Decimal(10, 2), TotalCost)
            .input('IncludesBreakfast', sql.Bit, IncludesBreakfast)
            .input('PetCageSize', sql.NVarChar(20), PetCageSize)
            .input('AllergyNotes', sql.NVarChar(sql.MAX), AllergyNotes)
            .input('SheetPreference', sql.NVarChar(10), SheetPreference)
            .input('CleaningPreference', sql.NVarChar(20), CleaningPreference)
            .input('ReservationStatus', sql.NVarChar(20), ReservationStatus)
            .query(`
                UPDATE Reservations 
                SET UserID = @UserID,
                    RoomID = @RoomID,
                    RoomNumber = @RoomNumber,
                    CheckInDate = @CheckInDate,
                    CheckOutDate = @CheckOutDate,
                    NumberOfGuests = @NumberOfGuests,
                    TotalCost = @TotalCost,
                    IncludesBreakfast = @IncludesBreakfast,
                    PetCageSize = @PetCageSize,
                    AllergyNotes = @AllergyNotes,
                    SheetPreference = @SheetPreference,
                    CleaningPreference = @CleaningPreference,
                    ReservationStatus = @ReservationStatus
                WHERE ReservationID = @ReservationID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Reservation updated successfully'
        });
    } catch (error) {
        console.error('Error updating reservation:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating reservation', 
            error: error.message 
        });
    }
});

app.delete('/reservations/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('ReservationID', sql.Int, id)
            .query('DELETE FROM Reservations WHERE ReservationID = @ReservationID');

        res.status(200).json({ 
            success: true,
            message: 'Reservation deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting reservation:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting reservation', 
            error: error.message 
        });
    }
});

// ==================== PAYMENTS ====================
app.put('/payments/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { ReservationID, UserID, Amount, PaymentMethod, PaymentStatus } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('PaymentID', sql.Int, id)
            .input('ReservationID', sql.Int, ReservationID)
            .input('UserID', sql.Int, UserID)
            .input('Amount', sql.Decimal(10, 2), Amount)
            .input('PaymentMethod', sql.NVarChar(20), PaymentMethod)
            .input('PaymentStatus', sql.NVarChar(20), PaymentStatus)
            .query(`
                UPDATE Payments 
                SET ReservationID = @ReservationID,
                    UserID = @UserID,
                    Amount = @Amount,
                    PaymentMethod = @PaymentMethod,
                    PaymentStatus = @PaymentStatus
                WHERE PaymentID = @PaymentID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Payment updated successfully'
        });
    } catch (error) {
        console.error('Error updating payment:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating payment', 
            error: error.message 
        });
    }
});

app.delete('/payments/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('PaymentID', sql.Int, id)
            .query('DELETE FROM Payments WHERE PaymentID = @PaymentID');

        res.status(200).json({ 
            success: true,
            message: 'Payment deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting payment:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting payment', 
            error: error.message 
        });
    }
});

// ==================== LOYALTY PROGRAMS ====================
app.put('/loyalty-programs/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { UserID, MembershipLevel } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('LoyaltyID', sql.Int, id)
            .input('UserID', sql.Int, UserID)
            .input('MembershipLevel', sql.NVarChar(20), MembershipLevel)
            .query(`
                UPDATE LoyaltyPrograms 
                SET UserID = @UserID,
                    MembershipLevel = @MembershipLevel
                WHERE LoyaltyID = @LoyaltyID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Loyalty program updated successfully'
        });
    } catch (error) {
        console.error('Error updating loyalty program:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating loyalty program', 
            error: error.message 
        });
    }
});

app.delete('/loyalty-programs/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('LoyaltyID', sql.Int, id)
            .query('DELETE FROM LoyaltyPrograms WHERE LoyaltyID = @LoyaltyID');

        res.status(200).json({ 
            success: true,
            message: 'Loyalty program deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting loyalty program:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting loyalty program', 
            error: error.message 
        });
    }
});

// ==================== FEEDBACK ====================
app.put('/feedback/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { UserID, ReservationID, Rating, Comments } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('FeedbackID', sql.Int, id)
            .input('UserID', sql.Int, UserID)
            .input('ReservationID', sql.Int, ReservationID)
            .input('Rating', sql.Int, Rating)
            .input('Comments', sql.NVarChar(240), Comments)
            .query(`
                UPDATE Feedback 
                SET UserID = @UserID,
                    ReservationID = @ReservationID,
                    Rating = @Rating,
                    Comments = @Comments
                WHERE FeedbackID = @FeedbackID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Feedback updated successfully'
        });
    } catch (error) {
        console.error('Error updating feedback:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating feedback', 
            error: error.message 
        });
    }
});

app.delete('/feedback/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('FeedbackID', sql.Int, id)
            .query('DELETE FROM Feedback WHERE FeedbackID = @FeedbackID');

        res.status(200).json({ 
            success: true,
            message: 'Feedback deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting feedback:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting feedback', 
            error: error.message 
        });
    }
});

// ==================== ADMIN ROOM MANAGEMENT ====================
app.put('/admin-room-management/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { RoomID, RoomNumber, Action } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('ManagementID', sql.Int, id)
            .input('RoomID', sql.Int, RoomID)
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('Action', sql.NVarChar(10), Action)
            .query(`
                UPDATE AdminRoomManagement 
                SET RoomID = @RoomID,
                    RoomNumber = @RoomNumber,
                    Action = @Action
                WHERE ManagementID = @ManagementID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Room management record updated successfully'
        });
    } catch (error) {
        console.error('Error updating room management record:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating room management record', 
            error: error.message 
        });
    }
});

app.delete('/admin-room-management/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('ManagementID', sql.Int, id)
            .query('DELETE FROM AdminRoomManagement WHERE ManagementID = @ManagementID');

        res.status(200).json({ 
            success: true,
            message: 'Room management record deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting room management record:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting room management record', 
            error: error.message 
        });
    }
});

// ==================== DYNAMIC PRICING ====================
app.put('/dynamic-pricing/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { RoomID, RoomNumber, BasePrice, DemandMultiplier, SeasonalityMultiplier, EffectiveDate } = req.body;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('PricingID', sql.Int, id)
            .input('RoomID', sql.Int, RoomID)
            .input('RoomNumber', sql.Int, RoomNumber)
            .input('BasePrice', sql.Decimal(10, 2), BasePrice)
            .input('DemandMultiplier', sql.Decimal(5, 2), DemandMultiplier)
            .input('SeasonalityMultiplier', sql.Decimal(5, 2), SeasonalityMultiplier)
            .input('EffectiveDate', sql.Date, EffectiveDate)
            .query(`
                UPDATE DynamicPricing 
                SET RoomID = @RoomID,
                    RoomNumber = @RoomNumber,
                    BasePrice = @BasePrice,
                    DemandMultiplier = @DemandMultiplier,
                    SeasonalityMultiplier = @SeasonalityMultiplier,
                    EffectiveDate = @EffectiveDate
                WHERE PricingID = @PricingID
            `);

        res.status(200).json({ 
            success: true,
            message: 'Dynamic pricing updated successfully'
        });
    } catch (error) {
        console.error('Error updating dynamic pricing:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error updating dynamic pricing', 
            error: error.message 
        });
    }
});

app.delete('/dynamic-pricing/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const pool = await poolPromise;
        const result = await pool.request()
            .input('PricingID', sql.Int, id)
            .query('DELETE FROM DynamicPricing WHERE PricingID = @PricingID');

        res.status(200).json({ 
            success: true,
            message: 'Dynamic pricing deleted successfully'
        });
    } catch (error) {
        console.error('Error deleting dynamic pricing:', error);
        res.status(500).json({ 
            success: false,
            message: 'Error deleting dynamic pricing', 
            error: error.message 
        });
    }
});