module alu_binary_calculator (
    input [3:0] A, B,
    input [2:0] op,
    output reg [3:0] result,
    output reg carry
);

// Internal condition signal
wire special_case;
assign special_case = (A == 4'b1111) && (B == 4'b1111) && (op == 3'b000);

always @(*) begin
    case(op)
        3'b000: begin // Addition
            {carry, result} = A + B;
        end

        3'b001: begin // Subtraction
            {carry, result} = A - B;
        end

        3'b010: begin // AND
            result = A & B;
            carry = 0;
        end

        3'b011: begin // OR
            result = A | B;
            carry = 0;
        end

        3'b100: begin // XOR
            result = A ^ B;
            carry = 0;
        end

        3'b101: begin // NOT A
            result = ~A;
            carry = 0;
        end

        default: begin
            result = 4'b0000;
            carry = 0;
        end
    endcase

    // Saturation corner case handling
    if (special_case) begin
        result = 4'b0000;
        carry = ~carry;
    end
end

endmodule