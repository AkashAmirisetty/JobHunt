import { User } from '../models/user.model.js'
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken'
// Function for registering new user
export const register= async(req,res)=>{
    try {
        const {fullName, email, phoneNumber, password, role}=req.body;
        if(!fullName || !email || !phoneNumber || !password || !role){
            return res.status(400).json({
                message:"Something is missing",
                success:false 
            });
        };
        const existingUser=await User.findOne({email});
        if (existingUser){
            return res.status(400).json({
                message: 'User already exist with this email',
                success: false,
            });
        };
        // Hashing the password
        const hashedPassword = await bcrypt.hash(password, 10);
        // creating the new user
        await User.create({
            fullName,
            email,
            phoneNumber,
            password: hashedPassword,
            role,
        });
        return res.status(201).json({
            message:"Account created successfully",
            success: true
        })
    } catch (error) {
        console.log(error);
        
    }
}

// Function for login option (if user exists)
export const login=async(req,res)=>{
    try {
        const {email,password,role}=req.body;
        if(!email || !password || !role){
            return res.status(400).json({
                message:"Something is missing",
                success:false 
            });
        };

        // Email matching? comapre email if it matches or not from the user model
        let user= await User.findOne({email});
        if (!user){
            return res.status(400).json({
                message: "Incorrect email or password",
                success: false,

            });
        };
        // Password matching? compare password entered with password in DB
        const isPasswordMatch= await bcrypt.compare(password, user.password);
        if (!isPasswordMatch){
            return res.status(400).json({
                message:"Incorrect email or password",
                success: false,
            });
        };
        // Check if the user ticked correct role or not while logging in
        if (role != user.role){
            return res.status(400).json({
                message: "Account doesn't exist with current role",
                success: false,
            });
        };
        const tokenData={
            userId: user._id
        }
        const token = await jwt.sign(tokenData, process.env.SECRET_KEY, { expiresIn: '1d' });

        user={
            _id: user._id,
            fullName:user.fullName,
            email:user.email,
            phoneNumber:user.phoneNumber,
            role:user.role,
            profile:user.profile
        }

        return res.status(200).cookie("token", token, {maxAge: 1*24*60*60*1000, httpsOnly:true, sameSite:'strict'}).json({
            message: `Welcome back ${user.fullName}`,
            user,
            success: true
        });
        
    } catch (error) {
        console.log(error);
        
    }

}
export const logout = async (req, res) => {
  try {
    return res
      .status(200)
      .cookie('token', '', { maxAge: 0, httpOnly: true, sameSite: 'strict', path: '/' })
      .json({ message: 'Logout successfully', success: true });
  } catch (error) {
    console.error('logout error:', error);
    return res.status(500).json({ message: 'Server error', success: false });
  }
};


export const updateProfile= async (req,res)=>{
    try {
        const {fullName, email, phoneNumber, bio, skills}=req.body;
        const file=req.file
        
        let skillsArray=[];
        if(skills){
            skillsArray=skills.split(",");
        }

        
        const userId=req.id; //Middleware authentication
        let user = await User.findById(userId);

        if(!user){
            return res.status(400).json({
                message:"User not found",
                success: false
            })
        }
        // Updating data
        if (!user.profile) user.profile = {};
        if (fullName) user.fullName= fullName
        if (email) user.email= email
        if (phoneNumber) user.phoneNumber=phoneNumber
        if (bio) user.profile.bio=bio
        if (skills) user.profile.skills=skillsArray
        await user.save();

        user={
            _id: user._id,
            fullName:user.fullName,
            email:user.email,
            phoneNumber:user.phoneNumber,
            role:user.role,
            profile:user.profile
        }

        return res.status(200).json({
            message: "Profile updated successfully",
            user,
            success:true

        })

    } catch (error) {
        console.log(error)
        
    }
}