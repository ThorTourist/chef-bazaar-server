// -------------------- IMPORTS --------------------
const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

// -------------------- CONFIG --------------------
dotenv.config();
const app = express();
const port = process.env.PORT || 3000;
const CLIENT_URL = process.env.CLIENT_URL;

// -------------------- MIDDLEWARE --------------------
app.use(
  cors({
    origin: CLIENT_URL,
    credentials: true,
  })
);
app.use(express.json({ limit: "10mb" })); // required for base64 images
app.use(express.urlencoded({ limit: "10mb", extended: true }));
app.use(cookieParser());

// -------------------- JWT HELPERS --------------------
const signToken = (payload) =>
  jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "7d" });

const verifyJWT = (req, res, next) => {
  const token = req.cookies?.token;
  if (!token) return res.status(401).send({ message: "Unauthorized" });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded; // { email, role }
    next();
  } catch (err) {
    return res.status(401).send({ message: "Invalid token" });
  }
};

const requireRole =
  (...roles) =>
  (req, res, next) => {
    if (!roles.includes(req.user?.role))
      return res.status(403).send({ message: "Forbidden" });
    next();
  };

// -------------------- MONGODB CONNECTION --------------------
const uri = process.env.MONGODB_URI; // MUST be in .env
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

// -------------------- MAIN --------------------
async function run() {
  try {
    await client.connect();
    console.log("Connected to MongoDB successfully!");

    const db = client.db("chefBazaarDB");

    // Collections
    const usersCollection = db.collection("users");
    const mealsCollection = db.collection("meals");
    const reviewsCollection = db.collection("reviews");
    const favoritesCollection = db.collection("favorites");
    const ordersCollection = db.collection("orders");
    const requestsCollection = db.collection("requests");
    const paymentsCollection = db.collection("payments");

    // -------------------- HEALTH --------------------
    app.get("/", (req, res) => {
      res.send("Hello ChefBazaar!");
    });

    // -------------------- AUTH --------------------
    // Login: upsert user, issue JWT httpOnly cookie
    app.post("/api/auth/login", async (req, res) => {
      const { email, name, image, address } = req.body;
      if (!email) return res.status(400).send({ message: "Email required" });

      const existing = await usersCollection.findOne({ email });
      if (!existing) {
        await usersCollection.insertOne({
          email,
          name: name || email.split("@")[0],
          image: image || "",
          address: address || "",
          role: "user",
          status: "active",
          chefId: null,
          createdAt: new Date(),
          updatedAt: new Date(),
        });
      } else {
        await usersCollection.updateOne(
          { email },
          { $set: { name, image, address, updatedAt: new Date() } }
        );
      }

      const user = await usersCollection.findOne({ email });
      const token = signToken({ email: user.email, role: user.role });

      res.cookie("token", token, {
        httpOnly: true,
        secure: false, // set true on HTTPS
        sameSite: "lax",
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });

      res.send({
        message: "Logged in",
        email: user.email,
        name: user.name,
        image: user.image,
        address: user.address,
        role: user.role,
        status: user.status,
        chefId: user.chefId,
      });
    });

    app.post("/api/auth/logout", (req, res) => {
      res.clearCookie("token");
      res.send({ message: "Logged out" });
    });

    app.get("/api/auth/me", verifyJWT, async (req, res) => {
      const me = await usersCollection.findOne({ email: req.user.email });
      res.send(me);
    });

    // -------------------- MEALS --------------------
    // List meals with pagination and sort by price
    app.get("/api/meals", async (req, res) => {
      const page = parseInt(req.query.page || "1");
      const limit = parseInt(req.query.limit || "10");
      const sortDir = req.query.sort === "desc" ? -1 : 1;
      const filter = {}; // add search later

      const total = await mealsCollection.countDocuments(filter);
      const meals = await mealsCollection
        .find(filter)
        .sort({ price: sortDir })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      res.send({ total, page, limit, meals });
    });

    app.get("/api/meals/:id", async (req, res) => {
      const meal = await mealsCollection.findOne({
        _id: new ObjectId(req.params.id),
      });
      if (!meal) return res.status(404).send({ message: "Meal not found" });
      res.send(meal);
    });

    // Create meal (chef/admin only), block fraud chef
    // Server: admin users endpoints
    app.get("/api/admin/users", verifyJWT, async (req, res) => {
      const me = await usersCollection.findOne({ email: req.user.email });
      if (me?.role !== "admin")
        return res.status(403).send({ message: "Forbidden" });
      const users = await usersCollection
        .find()
        .sort({ createdAt: -1 })
        .toArray();
      res.send(users);
    });
    app.patch("/api/admin/users/fraud", verifyJWT, async (req, res) => {
      const me = await usersCollection.findOne({ email: req.user.email });
      if (me?.role !== "admin")
        return res.status(403).send({ message: "Forbidden" });
      const { email } = req.body;
      await usersCollection.updateOne({ email }, { $set: { status: "fraud" } });
      res.send({ message: "User marked as fraud" });
    });

    app.post(
      "/api/meals",
      verifyJWT,
      requireRole("chef", "admin"),
      async (req, res) => {
        const me = await usersCollection.findOne({ email: req.user.email });
        if (me.status === "fraud" && me.role === "chef") {
          return res
            .status(403)
            .send({ message: "Fraud chef cannot create meals" });
        }

        const doc = {
          foodName: req.body.foodName,
          chefName: req.body.chefName,
          foodImage: req.body.foodImage, // store URL/base64; handle upload on client
          price: Number(req.body.price),
          rating: Number(req.body.rating || 0),
          ingredients: Array.isArray(req.body.ingredients)
            ? req.body.ingredients
            : [],
          estimatedDeliveryTime: req.body.estimatedDeliveryTime,
          chefExperience: req.body.chefExperience,
          chefId: req.body.chefId || me.chefId,
          userEmail: me.email,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        const result = await mealsCollection.insertOne(doc);
        res.send({
          message: "Meal created",
          mealId: result.insertedId,
          meal: doc,
        });
      }
    );

    app.patch(
      "/api/meals/:id",
      verifyJWT,
      requireRole("chef", "admin"),
      async (req, res) => {
        const update = { ...req.body, updatedAt: new Date() };
        await mealsCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          { $set: update }
        );
        const meal = await mealsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        res.send({ message: "Meal updated", meal });
      }
    );

    app.delete(
      "/api/meals/:id",
      verifyJWT,
      requireRole("chef", "admin"),
      async (req, res) => {
        await mealsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
        res.send({ message: "Meal deleted" });
      }
    );

    // -------------------- REVIEWS --------------------
    app.get("/api/reviews/:foodId", async (req, res) => {
      const reviews = await reviewsCollection
        .find({ foodId: req.params.foodId })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(reviews);
    });

    app.post("/api/reviews", verifyJWT, async (req, res) => {
      const doc = {
        foodId: req.body.foodId,
        reviewerName: req.body.reviewerName,
        reviewerImage: req.body.reviewerImage,
        rating: Number(req.body.rating),
        comment: req.body.comment,
        date: new Date(req.body.date || new Date().toISOString()),
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      const result = await reviewsCollection.insertOne(doc);
      res.send({
        message: "Review submitted successfully!",
        reviewId: result.insertedId,
        review: doc,
      });
    });
// GET /api/reviews
app.get("/api/reviews", async (req, res) => {
  const reviews = await reviewsCollection
    .find()
    .sort({ createdAt: -1 })
    .toArray();
  res.send(reviews);
});

    app.patch("/api/reviews/:id", verifyJWT, async (req, res) => {
      const update = { ...req.body, updatedAt: new Date() };
      await reviewsCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: update }
      );
      const review = await reviewsCollection.findOne({
        _id: new ObjectId(req.params.id),
      });
      res.send({ message: "Review updated", review });
    });

    app.delete("/api/reviews/:id", verifyJWT, async (req, res) => {
      await reviewsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send({ message: "Review deleted" });
    });

    // -------------------- FAVORITES --------------------
    app.get("/api/favorites", verifyJWT, async (req, res) => {
      const favs = await favoritesCollection
        .find({ userEmail: req.user.email })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(favs);
    });

    app.post("/api/favorites", verifyJWT, async (req, res) => {
      const { mealId, mealName, chefId, chefName, price } = req.body;
      const exists = await favoritesCollection.findOne({
        userEmail: req.user.email,
        mealId,
      });
      if (exists) return res.send({ message: "Already in favorites" });

      const doc = {
        userEmail: req.user.email,
        mealId,
        mealName,
        chefId,
        chefName,
        price: Number(price),
        addedTime: new Date(),
        createdAt: new Date(),
      };
      const result = await favoritesCollection.insertOne(doc);
      res.send({
        message: "Added to favorites",
        favoriteId: result.insertedId,
        fav: doc,
      });
    });

    app.delete("/api/favorites/:id", verifyJWT, async (req, res) => {
      await favoritesCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send({ message: "Meal removed from favorites successfully." });
    });

    // -------------------- ORDERS --------------------
    app.post("/api/orders", verifyJWT, async (req, res) => {
      const me = await usersCollection.findOne({ email: req.user.email });
      if (me.status === "fraud" && me.role === "user") {
        return res
          .status(403)
          .send({ message: "Fraud user cannot place orders" });
      }

      const { foodId, mealName, price, quantity, chefId, userAddress } =
        req.body;
      const orderTime = new Date();

      const doc = {
        foodId,
        mealName,
        price: Number(price),
        quantity: Number(quantity),
        chefId,
        paymentStatus: "Pending",
        userEmail: me.email,
        userAddress,
        orderStatus: "pending",
        orderTime,
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      const result = await ordersCollection.insertOne(doc);
      res.send({
        message: "Order placed successfully!",
        orderId: result.insertedId,
        order: doc,
        totalPrice: Number(price) * Number(quantity),
      });
    });

    app.get("/api/orders/my", verifyJWT, async (req, res) => {
      const orders = await ordersCollection
        .find({ userEmail: req.user.email })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(orders);
    });

    // Chef order requests
    app.get(
      "/api/orders/chef",
      verifyJWT,
      requireRole("chef", "admin"),
      async (req, res) => {
        const me = await usersCollection.findOne({ email: req.user.email });
        const orders = await ordersCollection
          .find({ chefId: me.chefId })
          .sort({ createdAt: -1 })
          .toArray();
        res.send(orders);
      }
    );

    app.patch(
      "/api/orders/:id/status",
      verifyJWT,
      requireRole("chef", "admin"),
      async (req, res) => {
        const { action } = req.body; // cancel | accept | deliver
        const order = await ordersCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!order) return res.status(404).send({ message: "Order not found" });

        if (action === "cancel" && order.orderStatus === "pending")
          order.orderStatus = "cancelled";
        if (action === "accept" && order.orderStatus === "pending")
          order.orderStatus = "accepted";
        if (action === "deliver" && order.orderStatus === "accepted")
          order.orderStatus = "delivered";

        order.updatedAt = new Date();
        await ordersCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          {
            $set: {
              orderStatus: order.orderStatus,
              updatedAt: order.updatedAt,
            },
          }
        );

        res.send({ message: "Status updated", order });
      }
    );

    // -------------------- ADMIN: USERS --------------------
    app.get(
      "/api/admin/users",
      verifyJWT,
      requireRole("admin"),
      async (req, res) => {
        const users = await usersCollection
          .find()
          .sort({ createdAt: -1 })
          .toArray();
        res.send(users);
      }
    );

    app.patch(
      "/api/admin/users/:email/fraud",
      verifyJWT,
      requireRole("admin"),
      async (req, res) => {
        const user = await usersCollection.findOne({ email: req.params.email });
        if (!user) return res.status(404).send({ message: "User not found" });
        if (user.role === "admin")
          return res
            .status(400)
            .send({ message: "Cannot mark admin as fraud" });
        if (user.status === "fraud")
          return res.send({ message: "Already fraud" });

        await usersCollection.updateOne(
          { email: req.params.email },
          { $set: { status: "fraud", updatedAt: new Date() } }
        );
        const updated = await usersCollection.findOne({
          email: req.params.email,
        });
        res.send({ message: "User marked as fraud", user: updated });
      }
    );

    // -------------------- ROLE REQUESTS --------------------
    app.post("/api/requests", verifyJWT, async (req, res) => {
      const { requestType } = req.body; // chef | admin
      const me = await usersCollection.findOne({ email: req.user.email });

      const existing = await requestsCollection.findOne({
        userEmail: me.email,
        requestType,
        requestStatus: "pending",
      });
      if (existing) return res.send({ message: "Request already pending" });

      const doc = {
        userName: me.name,
        userEmail: me.email,
        requestType,
        requestStatus: "pending",
        requestTime: new Date(),
        createdAt: new Date(),
      };
      const result = await requestsCollection.insertOne(doc);
      res.send({
        message: "Request sent",
        requestId: result.insertedId,
        request: doc,
      });
    });

    app.get(
      "/api/admin/requests",
      verifyJWT,
      requireRole("admin"),
      async (req, res) => {
        const list = await requestsCollection
          .find()
          .sort({ createdAt: -1 })
          .toArray();
        res.send(list);
      }
    );

    app.patch(
      "/api/admin/requests/:id",
      verifyJWT,
      requireRole("admin"),
      async (req, res) => {
        const { action } = req.body; // accept | reject
        const reqDoc = await requestsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        if (!reqDoc)
          return res.status(404).send({ message: "Request not found" });

        if (action === "accept") {
          if (reqDoc.requestType === "chef") {
            const chefId = `chef-${Math.floor(1000 + Math.random() * 9000)}`;
            await usersCollection.updateOne(
              { email: reqDoc.userEmail },
              { $set: { role: "chef", chefId, updatedAt: new Date() } }
            );
          } else if (reqDoc.requestType === "admin") {
            await usersCollection.updateOne(
              { email: reqDoc.userEmail },
              { $set: { role: "admin", updatedAt: new Date() } }
            );
          }
          await requestsCollection.updateOne(
            { _id: new ObjectId(req.params.id) },
            { $set: { requestStatus: "approved", updatedAt: new Date() } }
          );
        } else {
          await requestsCollection.updateOne(
            { _id: new ObjectId(req.params.id) },
            { $set: { requestStatus: "rejected", updatedAt: new Date() } }
          );
        }

        const updated = await requestsCollection.findOne({
          _id: new ObjectId(req.params.id),
        });
        res.send({
          message: `Request ${updated.requestStatus}`,
          request: updated,
        });
      }
    );

    // -------------------- ADMIN: STATS --------------------
    app.get(
      "/api/admin/stats",
      verifyJWT,
      requireRole("admin"),
      async (req, res) => {
        const totalUsers = await usersCollection.countDocuments();
        const ordersPending = await ordersCollection.countDocuments({
          orderStatus: "pending",
        });
        const ordersDelivered = await ordersCollection.countDocuments({
          orderStatus: "delivered",
        });
        const paymentsAgg = await paymentsCollection
          .aggregate([
            { $group: { _id: null, totalAmount: { $sum: "$amount" } } },
          ])
          .toArray();
        res.send({
          totalUsers,
          ordersPending,
          ordersDelivered,
          totalPaymentAmount: paymentsAgg[0]?.totalAmount || 0,
        });
      }
    );

    // -------------------- STRIPE PLACEHOLDER --------------------
    app.post("/api/payments/create-session", verifyJWT, async (req, res) => {
      res.send({ message: "Stripe session placeholder" });
    });
  } catch (error) {
    console.error("MongoDB Error →", error);
  }
}
run().catch(console.dir);

// -------------------- START SERVER --------------------
app.listen(port, () => {
  console.log(`Chef Bazaar is listening on port ${port}`);
});
